import unittest
from analyzer import analyze_scan
from history_store import append_scan_history, get_scan_by_id
from report import build_report
from scanner import is_local_host, normalize_url


class APIShieldCoreTests(unittest.TestCase):
    def test_normalize_url(self):
        url = "https://jsonplaceholder.typicode.com/todos/1"
        self.assertEqual(normalize_url(url), url)
        with self.assertRaises(ValueError):
            normalize_url("invalid-url-without-scheme")

    def test_local_host_detection(self):
        self.assertTrue(is_local_host("localhost"))
        self.assertTrue(is_local_host("127.0.0.1"))
        self.assertFalse(is_local_host("google.com"))

    def test_analyzer_findings_and_owasp_mapping(self):
        mock_scan = {
            "api_url": "http://example.com/api",
            "status_code": 200,
            "response_time": 0.12,
            "is_json": True,
            "reachable": True,
            "headers": {},
            "server_header": "Apache/2.4.41",
            "allow_methods": "GET, POST",
            "cors_origin": "*",
            "cors_credentials": None,
            "set_cookie_headers": [],
            "rate_limit_limit": None,
            "rate_limit_remaining": None,
            "rate_limit_retry_after": None,
        }

        analysis = analyze_scan(mock_scan)
        self.assertLess(analysis["score"], 100)
        self.assertIn(analysis["risk_level"], ["High", "Medium", "Low"])

        # Check OWASP category mapping
        findings = analysis["findings"]
        self.assertGreater(len(findings), 0)
        for finding in findings:
            self.assertIn("owasp_category", finding)
            self.assertTrue(finding["owasp_category"].startswith("API"))

    def test_graphql_and_soap_archetypes(self):
        mock_graphql = {
            "api_url": "https://example.com/graphql",
            "status_code": 200,
            "response_time": 0.1,
            "is_json": True,
            "reachable": True,
            "headers": {"Content-Type": "application/json"},
            "graphql_info": {"is_graphql": True, "introspection_enabled": True},
        }

        analysis = analyze_scan(mock_graphql)
        self.assertEqual(analysis["api_archetype"], "GraphQL API")
        titles = [f["title"] for f in analysis["findings"]]
        self.assertIn("GraphQL Introspection Enabled", titles)

        mock_soap = {
            "api_url": "https://example.com/service?wsdl",
            "status_code": 200,
            "response_time": 0.1,
            "is_json": False,
            "reachable": True,
            "headers": {"Content-Type": "text/xml"},
            "soap_info": {"is_soap": True, "wsdl_found": True},
        }

        analysis_soap = analyze_scan(mock_soap)
        self.assertEqual(analysis_soap["api_archetype"], "SOAP / WSDL API")

    def test_report_builder_and_history_store(self):
        mock_scan = {
            "api_url": "https://jsonplaceholder.typicode.com/todos/1",
            "status_code": 200,
            "response_time": 0.2,
            "is_json": True,
            "reachable": True,
            "headers": {"Content-Type": "application/json"},
            "server_header": None,
            "allow_methods": "GET",
            "cors_origin": None,
            "cors_credentials": None,
            "set_cookie_headers": [],
            "rate_limit_limit": None,
            "rate_limit_remaining": None,
            "rate_limit_retry_after": None,
        }

        report = build_report(mock_scan)
        self.assertIn("scan_id", report)
        self.assertIsNotNone(report["scan_id"])

        session_data = {"identifier": "test_student", "display_name": "Test Student"}
        saved_entry = append_scan_history(session_data, report)

        self.assertEqual(saved_entry["scan_id"], report["scan_id"])
        fetched_entry = get_scan_by_id(report["scan_id"])
        self.assertIsNotNone(fetched_entry)
        self.assertEqual(fetched_entry["api_url"], report["api_url"])

    def test_sensitive_stack_trace_leak_detection(self):
        mock_leak_scan = {
            "api_url": "https://example.com/api/error",
            "status_code": 500,
            "response_time": 0.1,
            "is_json": False,
            "reachable": True,
            "headers": {"Content-Type": "text/html"},
            "response_sample": "Traceback (most recent call last):\n  File 'app.py', line 12, in index\n    raise ValueError('Secret DB Error')",
        }

        analysis = analyze_scan(mock_leak_scan)
        titles = [f["title"] for f in analysis["findings"]]
        self.assertIn("Unhandled Error / Sensitive Stack Trace Exposed", titles)



if __name__ == "__main__":
    unittest.main()
