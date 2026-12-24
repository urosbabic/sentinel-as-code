import argparse
import collections
import html
import json
import re
import socket
import subprocess
import sys
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

import yaml


ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "dashboard"
SOURCE_PREFIX = "https://github.com/urosbabic/sentinel-as-code/blob/"
ROW_PATTERN = re.compile(
    r'<tr data-content-type="([^"]+)"><td><a href="([^"]+)"'
)


def block_network(*args, **kwargs):
    raise RuntimeError("Network access is disabled during dashboard analysis")


def query_values(value):
    queries = []
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str) and key.lower() in ("query", "querytext"):
                if isinstance(child, str) and child.strip():
                    queries.append(child)
            elif isinstance(child, (dict, list)):
                queries.extend(query_values(child))
    elif isinstance(value, list):
        for child in value:
            queries.extend(query_values(child))
    return queries


def declared_tables(data):
    result = set()
    connectors = data.get("requiredDataConnectors", [])
    if isinstance(connectors, list):
        for connector in connectors:
            if isinstance(connector, dict) and isinstance(connector.get("dataTypes"), list):
                result.update(
                    item.strip() for item in connector["dataTypes"]
                    if isinstance(item, str) and item.strip()
                )
    return result


def source_for_document(document):
    text = (DASHBOARD / document).read_text(encoding="utf-8")
    match = re.search(re.escape(SOURCE_PREFIX) + r'([0-9a-f]{40})/([^"?#]+)', text)
    if not match:
        raise ValueError(f"No pinned repository source for {document}")
    commit, path = match.groups()
    path = unquote(html.unescape(path))
    if PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts:
        raise ValueError(f"Invalid source path in {document}")
    return commit, path


def analyze(raw, kind, path, analyzer):
    suffix = PurePosixPath(path).suffix.lower()
    if kind not in ("analytic_rule", "workbook") or suffix not in (".yaml", ".yml", ".json"):
        return "Inventory only", 0, [], []
    source = raw.decode("utf-8-sig")
    data = json.loads(source) if suffix == ".json" else yaml.safe_load(source)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON/YAML object")

    if kind == "workbook":
        resources = data.get("resources")
        if isinstance(resources, list):
            workbooks = []
            for resource in resources:
                if isinstance(resource, dict) and isinstance(resource.get("properties"), dict):
                    serialized = resource["properties"].get("serializedData")
                    if isinstance(serialized, str):
                        workbook = json.loads(serialized)
                        if not isinstance(workbook, dict):
                            raise ValueError("Expected a workbook object")
                        workbooks.append(workbook)
            if not workbooks:
                return "Inventory only", 0, [], []
        else:
            workbooks = [data]
        queries = [
            query for workbook in workbooks
            for query in analyzer.extract_queries_from_workbook(workbook)
        ]
        declared = set()
    else:
        properties = data.get("properties") if isinstance(data.get("properties"), dict) else data
        queries = query_values(properties)
        declared = declared_tables(properties)

    detected = set()
    for query in queries:
        detected.update(analyzer.extract_tables_from_content_query(query, set(), {}))
    return (
        "Analyzed", len(queries),
        sorted(detected, key=str.casefold),
        sorted(declared, key=str.casefold),
    )


def main():
    parser = argparse.ArgumentParser(description="Analyze the dashboard snapshot using a local Solutions Analyzer.")
    parser.add_argument("--analyzer-dir", required=True, type=Path)
    args = parser.parse_args()

    sys.path.insert(0, str(args.analyzer_dir))
    import map_solutions_connectors_tables as analyzer

    socket.socket = block_network
    socket.create_connection = block_network
    analyzer.KNOWN_TABLES_LOWER, analyzer.KNOWN_TABLES_PROPER_CASE = analyzer.load_known_tables(args.analyzer_dir)
    if not analyzer.KNOWN_TABLES_LOWER:
        raise RuntimeError("The Analyzer's local table reference is unavailable")

    page = (DASHBOARD / "index.html").read_text(encoding="utf-8")
    rows = ROW_PATTERN.findall(page)
    if not rows or len(rows) != len(set(document for _, document in rows)):
        raise ValueError("Dashboard content rows are missing or have duplicate documents")
    metadata = {}
    commits = set()
    modes = collections.Counter()
    errors = []
    for kind, document in rows:
        commit, path = source_for_document(document)
        commits.add(commit)
        result = subprocess.run(
            ["git", "-C", str(ROOT), "show", f"{commit}:{path}"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            mode, query_count, detected, declared = analyze(result.stdout, kind, path, analyzer)
        except (UnicodeError, ValueError, TypeError, json.JSONDecodeError, yaml.YAMLError) as exc:
            mode, query_count, detected, declared = "Parse error", 0, [], []
            errors.append((path, str(exc)))
        modes[mode] += 1
        metadata[document] = {
            "path": path,
            "scope": str(PurePosixPath(path).parent),
            "mode": mode,
            "queries": query_count,
            "detected": detected,
            "declared": declared,
        }
    if len(commits) != 1:
        raise ValueError("Content rows do not share one pinned snapshot commit")

    output = "window.contentMetadata = " + json.dumps(
        metadata, ensure_ascii=True, separators=(",", ":")
    ) + ";\n"
    (DASHBOARD / "js" / "content-metadata.js").write_text(output, encoding="utf-8")
    print(f"Analyzed snapshot {next(iter(commits))}: {len(rows)} entries; {dict(modes)}")
    for path, error in errors:
        print(f"Parse error in {path}: {error}", file=sys.stderr)


if __name__ == "__main__":
    main()
