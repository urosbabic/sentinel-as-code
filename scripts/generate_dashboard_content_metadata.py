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
MICROSOFT_COMMIT = "828b3d9288baf165d211b9d0518b93369cc24a32"
MICROSOFT_ANALYZED = (
    ("Solutions/Microsoft Entra ID/Analytic Rules/BypassCondAccessRule.yaml", "analytic_rule"),
    ("Solutions/Azure Activity/Analytic Rules/TimeSeriesAnomaly_Mass_Cloud_Resource_Deletions.yaml", "analytic_rule"),
    ("Solutions/AWS Security Hub/XDR Detections/CloudTrailTrailEncryptionDisabled.yaml", "custom_detection"),
    ("Solutions/Azure Activity/XDR Workbooks/AzureActivity.json", "defender_workbook"),
)
PERSONAL_ISOC_DETECTIONS = (
    "MicrosoftSentinel/CustomDetections/Real-Time_User_Initiated_Click-through_Phishing_URL_Test_.json",
)
WORD = r"[A-Za-z_][A-Za-z0-9_]*"
KQL_LITERAL_OR_COMMENT = re.compile(
    r"""//[^\r\n]*|@?"(?:\\.|""|[^"\\])*"|@?'(?:\\.|''|[^'\\])*'"""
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


def required_data_connectors(data):
    entries = {}
    sources = [data]
    for key in ("properties", "rule"):
        nested = data.get(key)
        if isinstance(nested, dict):
            sources.append(nested)
    for source in sources:
        connectors = source.get("requiredDataConnectors")
        if connectors is None:
            continue
        if not isinstance(connectors, list):
            raise ValueError("Required data connectors must be a list")
        for connector in connectors:
            if not isinstance(connector, dict):
                raise ValueError("Required data connector must be an object")
            connector_id = connector.get("connectorId")
            if not isinstance(connector_id, str) or not connector_id.strip():
                raise ValueError("Required data connector must have a connectorId")
            data_types = connector.get("dataTypes", [])
            if not isinstance(data_types, list) or any(
                not isinstance(data_type, str) or not data_type.strip()
                for data_type in data_types
            ):
                raise ValueError("Required data connector dataTypes must be non-empty strings")
            entries.setdefault(connector_id.strip(), set()).update(
                data_type.strip() for data_type in data_types
            )
    return [
        {"connectorId": connector_id, "dataTypes": sorted(data_types, key=str.casefold)}
        for connector_id, data_types in sorted(entries.items(), key=lambda entry: entry[0].casefold())
    ]


def mask_kql(query):
    def blank(match):
        return "".join(char if char in "\r\n" else " " for char in match.group())

    return KQL_LITERAL_OR_COMMENT.sub(blank, query)


def has_anomalies_source(query, masked):
    source = re.compile(
        r"(?im)(?:^|[;({])\s*(?:let\s+\w+\s*=\s*)?Anomalies\s*\|"
        r"|(?i:\blet\s+\w+\s*=\s*Anomalies\s*;)"
        r"|(?i:\bunion\s+(?:isfuzzy\s*=\s*(?:true|false)\s+)?(?:\w+\s*,\s*)*Anomalies\b)"
        r"|(?i:\bunion\s+(?:isfuzzy\s*=\s*(?:true|false)\s+)?(?:\w+\s*,\s*)*\(\s*Anomalies\s*\))"
        r"|(?i:\bjoin\s+(?:kind\s*=\s*\w+\s*)?\(\s*Anomalies\s*\))"
        r"|(?i:\blet\s+\w+\s*=\s*\(\s*Anomalies\s*\)\s*;)"
        r"|(?i:\b(?:database|cluster)\s*\([^)]*\)\s*\.\s*Anomalies\b)"
    )
    if source.search(masked) or re.fullmatch(r"\s*Anomalies\s*;?\s*", masked, re.I):
        return True
    for call in re.finditer(r"\btable\s*\(", masked):
        if re.match(r"""\s*(['"])Anomalies\1\s*\)""", query[call.end():], re.I):
            return True
    return False


def table_evidence(query, analyzer):
    masked = mask_kql(query)
    detected = set(analyzer.extract_tables_from_content_query(query, set(), {}))
    column = re.search(
        r"\b(?:extend|project)\s*\(\s*Anomalies\s*,[^)]*\)\s*=\s*series_decompose_anomalies\s*\(",
        masked, re.I,
    )
    if column and not has_anomalies_source(query, masked):
        detected = {name for name in detected if name.lower() != "anomalies"}

    dynamic = bool(re.search(rf"(?i:\btable)\s*\(\s*{WORD}\s*\)", masked))
    inferred = set()
    function = re.compile(
        rf"(?i:\blet)\s+({WORD})\s*=\s*\(\s*({WORD})\s*:\s*(?i:string)\s*\)\s*\{{([^{{}}]*)\}}"
    )
    for definition in function.finditer(masked):
        name, parameter, body = definition.groups()
        if len(re.findall(rf"(?i:\blet)\s+{re.escape(name)}\s*=", masked)) != 1:
            continue
        if not re.search(rf"(?i:\btable)\s*\(\s*{re.escape(parameter)}\s*\)", body):
            continue
        if re.search(rf"(?i:\blet)\s+{re.escape(parameter)}\s*=", body):
            continue
        for call in re.finditer(rf"\b{re.escape(name)}\s*\(", masked):
            if definition.start() <= call.start() < definition.end():
                continue
            argument = re.match(rf"""\s*(['"])({WORD})\1\s*\)""", query[call.end():])
            if argument and analyzer.is_valid_table_candidate(argument.group(2)):
                inferred.add(argument.group(2))
    return detected, inferred, dynamic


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


def attack_metadata(raw, kind, path):
    if kind not in ("analytic_rule", "custom_detection"):
        return None
    data = json.loads(raw.decode("utf-8-sig")) if PurePosixPath(path).suffix.lower() == ".json" else yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON/YAML object")
    properties = data.get("rule") if isinstance(data.get("rule"), dict) else data.get("properties")
    if not isinstance(properties, dict):
        properties = data
    tactics, techniques, invalid = set(), set(), set()

    def add_techniques(values):
        if values is None:
            return
        if not isinstance(values, list):
            raise ValueError("ATT&CK techniques must be a list")
        for value in values:
            if not isinstance(value, str) or not value.strip():
                raise ValueError("ATT&CK technique must be a non-empty string")
            value = value.strip()
            (techniques if re.fullmatch(r"T\d{4}(?:\.\d{3})?", value) else invalid).add(value)

    def add_tactics(values):
        if values is None:
            return
        if not isinstance(values, list):
            raise ValueError("ATT&CK tactics must be a list")
        for value in values:
            if isinstance(value, str) and value.strip():
                tactics.add(value.strip())
            elif isinstance(value, dict) and isinstance(value.get("tactic"), str) and value["tactic"].strip():
                tactics.add(value["tactic"].strip())
                nested = value.get("techniques", [])
                if not isinstance(nested, list):
                    raise ValueError("ATT&CK tactic techniques must be a list")
                for technique in nested:
                    if not isinstance(technique, dict):
                        raise ValueError("ATT&CK tactic technique must be an object")
                    add_techniques([technique["technique"]] if "technique" in technique else [])
                    add_techniques(technique.get("subTechniques"))
            else:
                raise ValueError("ATT&CK tactic must be a non-empty string or tactic object")

    add_tactics(properties.get("tactics"))
    for key in ("techniques", "relevantTechniques"):
        add_techniques(properties.get(key))
    action = properties.get("detectionAction")
    alert = action.get("alertTemplate") if isinstance(action, dict) else None
    if isinstance(alert, dict):
        add_tactics(alert.get("tactics"))
        add_techniques(alert.get("mitreTechniques"))
    return {
        "tactics": sorted(tactics, key=str.casefold),
        "techniques": sorted(techniques),
        "invalid": sorted(invalid),
        "requiredConnectors": required_data_connectors(data),
    }


def analyze(raw, kind, path, analyzer):
    suffix = PurePosixPath(path).suffix.lower()
    if kind not in ("analytic_rule", "workbook", "custom_detection", "defender_workbook") or suffix not in (".yaml", ".yml", ".json"):
        return "Inventory only", 0, [], [], [], False
    source = raw.decode("utf-8-sig")
    data = json.loads(source) if suffix == ".json" else yaml.safe_load(source)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON/YAML object")

    if kind in ("workbook", "defender_workbook"):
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
                return "Inventory only", 0, [], [], [], False
        else:
            workbooks = [data]
        queries = [
            query for workbook in workbooks
            for query in analyzer.extract_queries_from_workbook(workbook)
        ]
        declared = set()
    else:
        if kind == "custom_detection" and isinstance(data.get("rule"), dict):
            properties = data["rule"]
        else:
            properties = data.get("properties") if isinstance(data.get("properties"), dict) else data
        queries = query_values(properties)
        declared = declared_tables(data) | declared_tables(properties)

    detected = set()
    inferred = set()
    dynamic = False
    for query in queries:
        found, resolved, has_dynamic = table_evidence(query, analyzer)
        detected.update(found)
        inferred.update(resolved)
        dynamic = dynamic or has_dynamic
    return (
        "Analyzed", len(queries),
        sorted(detected, key=str.casefold),
        sorted(inferred, key=str.casefold),
        sorted(declared, key=str.casefold),
        dynamic,
    )


def main():
    parser = argparse.ArgumentParser(description="Analyze the dashboard snapshot using a local Solutions Analyzer.")
    parser.add_argument("--analyzer-dir", required=True, type=Path)
    parser.add_argument("--microsoft-repo", required=True, type=Path)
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
            mode, query_count, detected, inferred, declared, dynamic = analyze(result.stdout, kind, path, analyzer)
        except (UnicodeError, ValueError, TypeError, json.JSONDecodeError, yaml.YAMLError) as exc:
            mode, query_count, detected, inferred, declared, dynamic = "Parse error", 0, [], [], [], False
            errors.append((path, str(exc)))
        attack = None
        if mode == "Analyzed":
            try:
                attack = attack_metadata(result.stdout, kind, path)
            except (UnicodeError, ValueError, TypeError, json.JSONDecodeError, yaml.YAMLError) as exc:
                errors.append((path, f"ATT&CK metadata: {exc}"))
        modes[mode] += 1
        metadata[document] = {
            "path": path,
            "scope": str(PurePosixPath(path).parent),
            "mode": mode,
            "queries": query_count,
            "detected": detected,
            "inferred": inferred,
            "declared": declared,
            "dynamic": dynamic,
            "attack": attack,
        }
    if len(commits) != 1:
        raise ValueError("Content rows do not share one pinned snapshot commit")

    output = "window.contentMetadata = " + json.dumps(
        metadata, ensure_ascii=True, separators=(",", ":")
    ) + ";\n"
    samples = (DASHBOARD / "js" / "microsoft-samples.js").read_text(encoding="utf-8")
    if MICROSOFT_COMMIT not in samples or any(path not in samples for path, _ in MICROSOFT_ANALYZED):
        raise ValueError("Microsoft analyzed sample manifest does not match the pinned sources")
    microsoft_metadata = {}
    for path, kind in MICROSOFT_ANALYZED:
        result = subprocess.run(
            ["git", "-C", str(args.microsoft_repo), "show", f"{MICROSOFT_COMMIT}:{path}"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        mode, query_count, detected, inferred, declared, dynamic = analyze(
            result.stdout, kind, path, analyzer
        )
        if mode != "Analyzed" or not query_count:
            raise ValueError(f"No analyzable query found in Microsoft sample: {path}")
        microsoft_metadata[path] = {
            "mode": mode, "queries": query_count, "detected": detected,
            "inferred": inferred, "declared": declared, "dynamic": dynamic,
            "attack": attack_metadata(result.stdout, kind, path),
        }
    commit = next(iter(commits))
    additional_personal = []
    for path in PERSONAL_ISOC_DETECTIONS:
        result = subprocess.run(
            ["git", "-C", str(ROOT), "show", f"{commit}:{path}"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        source = json.loads(result.stdout.decode("utf-8-sig"))
        rule = source.get("rule") if isinstance(source, dict) else None
        name = rule.get("displayName") if isinstance(rule, dict) else None
        mode, query_count, detected, inferred, declared, dynamic = analyze(
            result.stdout, "custom_detection", path, analyzer
        )
        if not isinstance(name, str) or not name.strip() or mode != "Analyzed" or not query_count:
            raise ValueError(f"No display name or analyzable query found in personal ISOC sample: {path}")
        additional_personal.append({
            "name": name, "path": path, "type": "ISOC Custom Detection", "mode": mode,
            "queries": query_count, "detected": detected, "inferred": inferred,
            "declared": declared, "dynamic": dynamic,
            "attack": attack_metadata(result.stdout, "custom_detection", path),
        })
    (DASHBOARD / "js" / "content-metadata.js").write_text(output, encoding="utf-8")
    (DASHBOARD / "js" / "microsoft-content-metadata.js").write_text(
        "window.microsoftContentMetadata = " + json.dumps(
            microsoft_metadata, ensure_ascii=True, separators=(",", ":")
        ) + ";\n", encoding="utf-8"
    )
    (DASHBOARD / "js" / "personal-isoc-metadata.js").write_text(
        "window.personalIsocMetadata = " + json.dumps(
            {"commit": commit, "items": additional_personal}, ensure_ascii=True, separators=(",", ":")
        ) + ";\n", encoding="utf-8"
    )
    print(f"Analyzed snapshot {next(iter(commits))}: {len(rows)} entries; {dict(modes)}")
    for path, error in errors:
        print(f"Parse error in {path}: {error}", file=sys.stderr)


if __name__ == "__main__":
    main()
