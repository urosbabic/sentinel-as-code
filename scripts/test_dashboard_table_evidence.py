import importlib.util
import unittest
from pathlib import Path


path = Path(__file__).with_name("generate_dashboard_content_metadata.py")
spec = importlib.util.spec_from_file_location("dashboard_metadata", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class Analyzer:
    def __init__(self, detected=()):
        self.detected = set(detected)

    def extract_tables_from_content_query(self, query, parsers, mappings):
        return self.detected

    def is_valid_table_candidate(self, name):
        return name in {"SigninLogs", "AADNonInteractiveUserSignInLogs"}

    def extract_queries_from_workbook(self, workbook):
        return [workbook["query"]]


class TableEvidenceTests(unittest.TestCase):
    def test_anomaly_column_is_not_a_table(self):
        query = """
        union SigninLogs, AADNonInteractiveUserSignInLogs
        | extend (Anomalies, Score, Baseline) = series_decompose_anomalies(Count, 1)
        | where Anomalies > 0
        | project Anomalies,
            Anomalies)
        """
        detected, _, _ = module.table_evidence(query, Analyzer({"Anomalies", "SigninLogs"}))
        self.assertEqual(detected, {"SigninLogs"})

    def test_actual_anomalies_table_is_retained(self):
        assignment = "| extend (Anomalies, Score, Baseline) = series_decompose_anomalies(Count, 1)"
        for source in (
            "Anomalies\n", "union SigninLogs, Anomalies\n",
            "union SigninLogs, (Anomalies)\n", "SigninLogs | join (Anomalies)\n",
            "let a = (Anomalies);\n", "table('Anomalies')\n",
        ):
            with self.subTest(source=source):
                detected, _, _ = module.table_evidence(source + assignment, Analyzer({"Anomalies"}))
                self.assertIn("Anomalies", detected)

    def test_literal_function_arguments_are_inferred_separately(self):
        query = """
        let f = (name:string) { table(name) | count };
        f("SigninLogs");
        f('AADNonInteractiveUserSignInLogs');
        f(someVariable);
        f("NotARealTable");
        // f("SigninLogs")
        print text = 'f("SigninLogs")'
        """
        detected, inferred, dynamic = module.table_evidence(query, Analyzer())
        self.assertFalse(detected)
        self.assertEqual(inferred, {"SigninLogs", "AADNonInteractiveUserSignInLogs"})
        self.assertTrue(dynamic)

    def test_unrelated_or_ambiguous_calls_are_not_guessed(self):
        cases = (
            '// let f = (name:string) { table(name) }; f("SigninLogs")',
            'let f = (name:string) { print name }; f("SigninLogs")',
            'let f = (name:string) { table(Name) }; F("SigninLogs")',
            'let f = (name:string) { table(name) }; let f = (name:string) { table(name) }; f("SigninLogs")',
        )
        for query in cases:
            with self.subTest(query=query):
                _, inferred, _ = module.table_evidence(query, Analyzer())
                self.assertFalse(inferred)

    def test_nonliteral_call_is_marked_dynamic(self):
        query = "let f = (name:string) { table(name) }; f(variable)"
        _, inferred, dynamic = module.table_evidence(query, Analyzer())
        self.assertFalse(inferred)
        self.assertTrue(dynamic)

    def test_graph_custom_detection_query_is_analyzed(self):
        raw = b'{"rule":{"queryCondition":{"queryText":"SigninLogs | count"}}}'
        mode, count, detected, inferred, declared, dynamic = module.analyze(
            raw, "custom_detection", "example.json", Analyzer({"SigninLogs"})
        )
        self.assertEqual((mode, count, detected, inferred, declared, dynamic),
                         ("Analyzed", 1, ["SigninLogs"], [], [], False))

    def test_isoc_workbook_query_is_analyzed(self):
        raw = b'{"query":"SigninLogs | count"}'
        mode, count, detected, inferred, declared, dynamic = module.analyze(
            raw, "defender_workbook", "example.json", Analyzer({"SigninLogs"})
        )
        self.assertEqual((mode, count, detected, inferred, declared, dynamic),
                         ("Analyzed", 1, ["SigninLogs"], [], [], False))


if __name__ == "__main__":
    unittest.main()
