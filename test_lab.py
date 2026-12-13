"""Regression tests for the synthetic dataset, generated HTML and local console."""

from __future__ import annotations

import contextlib
import csv
import http.client
import io
import ipaddress
import json
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import generate
import kql
import lab

ROOT = Path(__file__).parent
DATA = ROOT / "data"
HTML = ROOT / "static/index.html"

IP_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def csv_rows(table: str) -> list[dict[str, str]]:
    with (DATA / f"{table}.csv").open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def ingest_rows(table: str) -> list[dict[str, str]]:
    with (DATA / f"{table}.ingest.csv").open(newline="", encoding="utf-8") as handle:
        raw = list(csv.reader(handle))
    return [dict(zip(generate.schema[table], row, strict=True)) for row in raw]


def datetime_column(table: str) -> str | None:
    if "TimeGenerated" in generate.schema[table]:
        return "TimeGenerated"
    if "Timestamp" in generate.schema[table]:
        return "Timestamp"
    return None


def block(html: str, start: str, end: str) -> str:
    _, remainder = html.split(start, 1)
    return remainder.split(end, 1)[0]


class Dataset(unittest.TestCase):
    def test_counts_and_headers(self):
        counts = json.loads((DATA / "counts.json").read_text(encoding="utf-8"))
        self.assertEqual(set(counts), set(generate.schema))
        for table, expected in counts.items():
            rows = csv_rows(table)
            self.assertEqual(len(rows), expected, table)
            self.assertEqual(list(rows[0]), list(generate.schema[table]), table)
            self.assertEqual(len(ingest_rows(table)), expected, table)

    def test_ingest_parity(self):
        for table, columns in generate.schema.items():
            source = csv_rows(table)
            ingest = ingest_rows(table)
            self.assertEqual(len(source), len(ingest), table)
            for index, (left, right) in enumerate(zip(source, ingest, strict=True)):
                for column, kind in columns.items():
                    value = left[column]
                    if kind == "bool":
                        value = value.lower()
                        self.assertIn(value, {"true", "false"}, f"{table}:{index}:{column}")
                    elif kind == "int":
                        value = str(int(value))
                    self.assertEqual(value, right[column], f"{table}:{index}:{column}")

    def test_shift_window(self):
        start = datetime(2026, 12, 10, 8, tzinfo=timezone.utc)
        end = start + timedelta(hours=8)
        for table in generate.schema:
            column = datetime_column(table)
            if not column:
                continue
            for row in csv_rows(table):
                moment = datetime.fromisoformat(row[column].replace("Z", "+00:00"))
                self.assertGreaterEqual(moment, start, f"{table}: {moment}")
                self.assertLess(moment, end, f"{table}: {moment}")

    def test_reserved_network_indicators(self):
        for table, columns in generate.schema.items():
            for field in ("IPAddress", "IpAddress", "RemoteIP"):
                if field not in columns:
                    continue
                for row in csv_rows(table):
                    address = ipaddress.ip_address(row[field])
                    self.assertTrue(
                        any(address in network for network in IP_NETWORKS),
                        f"{table}.{field}: {address}",
                    )

    def test_documentation_domains(self):
        for table, columns in generate.schema.items():
            for row in csv_rows(table):
                for field in ("SenderFromAddress", "RecipientEmailAddress", "AccountUpn", "UserPrincipalName"):
                    if field in columns:
                        domain = row[field].rsplit("@", 1)[-1]
                        self.assertTrue(domain.endswith(".example"), f"{table}.{field}: {row[field]}")
                if "RemoteUrl" in columns:
                    self.assertTrue(row["RemoteUrl"].endswith(".example"), row["RemoteUrl"])
                if "Url" in columns:
                    host = urllib.parse.urlparse(row["Url"]).hostname
                    self.assertIsNotNone(host)
                    self.assertTrue(host.endswith(".example"), row["Url"])

    def test_hashes_and_change_record(self):
        for row in csv_rows("DeviceProcessEvents"):
            self.assertRegex(row["SHA256"], SHA256_RE)
        change = csv_rows("LabChangeLog")
        expected = [
            row
            for row in csv_rows("DeviceProcessEvents")
            if row["DeviceName"] == "WS-ITOPS" and "inventory.ps1" in row["ProcessCommandLine"]
        ][0]["SHA256"]
        self.assertTrue(any(expected in row["Description"] for row in change))

    def test_cases_match_alerts_and_tables(self):
        cases = json.loads((ROOT / "cases.json").read_text(encoding="utf-8"))
        alerts = {row["AlertId"]: row for row in csv_rows("LabAlerts")}
        self.assertEqual(len(cases), len(alerts))
        self.assertEqual(len({case["id"] for case in cases}), len(cases))
        for case in cases:
            self.assertIn(case["id"], alerts)
            alert = alerts[case["id"]]
            self.assertEqual(alert["Severity"], case["severity"])
            self.assertEqual(
                alert["TimeGenerated"],
                "2026-12-10T" + case["time"].replace(" UTC", "") + ":00Z",
                case["id"],
            )
            for table in case["tables"]:
                self.assertIn(table, generate.schema, f"{case['id']}: {table}")

    def test_html_contains_current_data_and_cases(self):
        html = HTML.read_text(encoding="utf-8")
        data_block = block(html, generate.DATA_START, generate.DATA_END).strip()
        self.assertTrue(data_block.startswith("const data="))
        embedded = json.loads(data_block[len("const data=") :].rstrip(";"))
        expected = {table: generate.typed_rows(table) for table in generate.schema}
        self.assertEqual(embedded, expected)

        cases_block = block(html, generate.CASES_START, generate.CASES_END).strip()
        self.assertTrue(cases_block.startswith("const cases="))
        embedded_cases = json.loads(cases_block[len("const cases=") :].rstrip(";"))
        self.assertEqual(embedded_cases, json.loads((ROOT / "cases.json").read_text(encoding="utf-8")))

    def test_html_structure(self):
        html = HTML.read_text(encoding="utf-8")
        for fragment in (
            "<head>",
            "</head>",
            "<body>",
            "</body>",
            "<noscript>",
            'rel="icon"',
            'href="icon.png"',
            'class="brand-icon"',
        ):
            self.assertIn(fragment, html)
        self.assertEqual(html.count(generate.DATA_START), 1)
        self.assertEqual(html.count(generate.CASES_START), 1)

    def test_brand_assets(self):
        for name, size in (("static/icon.png", (256, 256)), ("static/logo.png", (928, 320))):
            with self.subTest(asset=name):
                data = (ROOT / name).read_bytes()
                self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
                self.assertEqual(struct.unpack(">II", data[16:24]), size)
                self.assertLess(len(data), 200_000)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn('src="static/logo.png"', readme)
        self.assertIn("KustoLab", readme)

    def test_html_script_is_valid_javascript(self):
        html = HTML.read_text(encoding="utf-8")
        script = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
        for function in ("const $=", "function element", "function renderTable", "function browser", "function choose"):
            self.assertIn(function, script)
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lab.js"
            path.write_text(script, encoding="utf-8")
            result = subprocess.run(
                [node, "--check", str(path)],
                capture_output=True,
                text=True,
                timeout=30,
            )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_generate_check(self):
        result = subprocess.run(
            [sys.executable, "generate.py", "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("up to date", result.stdout)


class FakeKusto(BaseHTTPRequestHandler):
    """Small emulator used to exercise the client and seed without Docker."""

    protocol_version = "HTTP/1.1"
    mode = "ok"
    bad_table = None
    bad_count = 0
    commands: list[tuple[str, dict]] = []
    ingested: set[str] = set()

    def log_message(self, *_args):
        pass

    def reply(self, status: int, body: bytes, content_type: str):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def reply_json(self, payload: dict):
        self.reply(
            200,
            json.dumps(payload).encode(),
            "application/json",
        )

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length))
        type(self).commands.append((self.path, payload))
        if self.mode == "html":
            return self.reply(200, b"<html>not JSON</html>", "text/html")
        if self.mode == "503":
            return self.reply(503, b"starting", "text/plain")
        csl = payload.get("csl", "")
        if self.path.endswith("/mgmt"):
            if csl.startswith(".show databases"):
                return self.reply_json(
                    {
                        "Tables": [
                            {
                                "Columns": [{"ColumnName": "DatabaseName", "ColumnType": "string"}],
                                "Rows": [],
                            }
                        ]
                    }
                )
            if csl.startswith(".ingest into table "):
                table = csl[len(".ingest into table ") :].split("(", 1)[0]
                self.ingested.add(table)
            return self.reply_json({"Tables": [{"Columns": [], "Rows": []}]})
        if "gettype" in csl:
            rows = [[0]]
        elif "| count" in csl:
            table = csl.split("|", 1)[0].strip()
            if table == self.bad_table:
                rows = [[self.bad_count]]
            else:
                rows = [[kql.COUNTS[table] if table in self.ingested else 0]]
        else:
            rows = []
        return self.reply_json(
            {
                "Tables": [
                    {
                        "Columns": [{"ColumnName": "Count", "ColumnType": "long"}],
                        "Rows": rows,
                    }
                ]
            }
        )


class KustoClient(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeKusto)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        self.saved = (kql.BASE, kql.DB, kql.TIMEOUT)
        kql.BASE = f"http://127.0.0.1:{self.port}"
        kql.DB = "FakeLab"
        kql.TIMEOUT = 5
        FakeKusto.mode = "ok"
        FakeKusto.bad_table = None
        FakeKusto.bad_count = 0
        FakeKusto.commands = []
        FakeKusto.ingested = set()

    def tearDown(self):
        kql.BASE, kql.DB, kql.TIMEOUT = self.saved

    def test_query_uses_database_and_returns_table(self):
        FakeKusto.ingested = set(kql.COUNTS)
        result = kql.query("SigninLogs | count")
        self.assertEqual(result["columns"], ["Count"])
        self.assertEqual(result["rows"], [[140]])
        self.assertEqual(FakeKusto.commands[-1][1], {"csl": "SigninLogs | count", "db": "FakeLab"})

    def test_empty_and_management_queries_are_rejected(self):
        for csl in (
            "",
            "   ",
            ".show databases",
            "\ufeff.show databases",
            "// comment\n.show databases",
            "/* block */ .show tables",
        ):
            with self.subTest(csl=csl), self.assertRaises(ValueError):
                kql.query(csl)
        self.assertEqual(FakeKusto.commands, [])

    def test_non_json_response_is_reported(self):
        FakeKusto.mode = "html"
        with self.assertRaises(RuntimeError) as raised:
            kql.request("SigninLogs | count")
        self.assertIn("non-JSON", str(raised.exception))

    def test_http_503_means_unavailable(self):
        FakeKusto.mode = "503"
        with self.assertRaises(kql.KustoUnavailable):
            kql.request("SigninLogs | count")

    def test_unreachable_emulator_means_unavailable(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            unused_port = sock.getsockname()[1]
        with patch.object(kql, "BASE", f"http://127.0.0.1:{unused_port}"):
            with self.assertRaises(kql.KustoUnavailable):
                kql.request("SigninLogs | count")

    def test_seed_creates_the_configured_database(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            kql.seed()
        text = output.getvalue()
        self.assertIn("Dataset verified.", text)
        self.assertIn("SigninLogs: 140/140", text)
        commands = [payload["csl"] for _path, payload in FakeKusto.commands]
        self.assertTrue(any(command.startswith(".create database FakeLab persist") for command in commands))
        self.assertIn('.ingest into table UrlClickEvents(@"/labdata/UrlClickEvents.ingest.csv")', commands)
        self.assertTrue(any("gettype(IsClickedThrough)" in command for command in commands))
        self.assertTrue(any("gettype(Approved)" in command for command in commands))

    def test_seed_refuses_partial_tables(self):
        FakeKusto.bad_table = "SigninLogs"
        FakeKusto.bad_count = 1
        output = io.StringIO()
        with self.assertRaises(RuntimeError), contextlib.redirect_stdout(output):
            kql.seed()
        commands = [payload["csl"] for _path, payload in FakeKusto.commands]
        self.assertFalse(any(command.startswith(".ingest into table SigninLogs") for command in commands))

    def test_check_verifies_counts_and_types(self):
        FakeKusto.ingested = set(kql.COUNTS)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            kql.check()
        self.assertIn("Dataset verified.", output.getvalue())


class QuietHandler(lab.Handler):
    def log_message(self, *_args):
        pass


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
        cls.port = cls.server.server_port
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, method="GET", path="/", body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        request_headers = {"Origin": self.base}
        if headers:
            request_headers.update(headers)
        connection.request(method, path, body, request_headers)
        response = connection.getresponse()
        data = response.read()
        result = (response.status, dict(response.getheaders()), data)
        connection.close()
        return result

    def post_json(self, payload, headers=None):
        body = json.dumps(payload).encode()
        request_headers = {"Content-Type": "application/json"}
        if headers:
            request_headers.update(headers)
        return self.request("POST", "/query", body, request_headers)

    def test_console_and_security_headers(self):
        status, headers, body = self.request()
        self.assertEqual(status, 200)
        self.assertIn(b"KustoLab", body)
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")

    def test_favicon_and_unknown_paths(self):
        status, _headers, body = self.request(path="/favicon.ico")
        self.assertEqual((status, body), (204, b""))
        status, headers, body = self.request(path="/icon.png")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "image/png")
        self.assertTrue(body.startswith(b"\x89PNG\r\n\x1a\n"))
        status, _headers, _body = self.request(path="/missing")
        self.assertEqual(status, 404)
        status, _headers, _body = self.request("POST", "/missing", b"{}", {"Content-Type": "application/json"})
        self.assertEqual(status, 404)

    def test_query_success(self):
        result = {"columns": ["Count"], "rows": [[140]]}
        with patch("kql.query", return_value=result) as query:
            status, _headers, body = self.post_json({"query": "SigninLogs | count"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"columns": ["Count"], "rows": [[140]], "total": 1})
        query.assert_called_once_with("SigninLogs | count")

    def test_malformed_payloads_return_json_400(self):
        payloads = (b"[]", b'"x"', b"{}", b'{"query":123}', b"not json", b"")
        for payload in payloads:
            with self.subTest(payload=payload):
                status, headers, body = self.request(
                    "POST",
                    "/query",
                    payload,
                    {"Content-Type": "application/json"},
                )
                self.assertEqual(status, 400)
                self.assertEqual(headers["Content-Type"], "application/json; charset=utf-8")
                self.assertIn("error", json.loads(body))

    def test_content_type_is_parsed_tolerantly(self):
        with patch("kql.query", return_value={"columns": ["Count"], "rows": [[1]]}):
            for content_type in ("application/json ; charset=utf-8", "Application/JSON"):
                with self.subTest(content_type=content_type):
                    status, _headers, _body = self.post_json(
                        {"query": "SigninLogs | count"},
                        {"Content-Type": content_type},
                    )
                    self.assertEqual(status, 200)

    def test_missing_content_type_and_oversized_body(self):
        status, _headers, _body = self.request("POST", "/query", b'{"query":"x"}')
        self.assertEqual(status, 400)
        status, _headers, _body = self.request(
            "POST",
            "/query",
            b"x" * (lab.MAX_BODY + 1),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 413)

    def test_row_limit_and_total(self):
        result = {"columns": ["N"], "rows": [[index] for index in range(600)]}
        with patch("kql.query", return_value=result):
            status, _headers, body = self.post_json({"query": "SigninLogs"})
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["total"], 600)
        self.assertEqual(len(payload["rows"]), lab.MAX_ROWS)

    def test_origin_and_host_are_enforced(self):
        status, _headers, _body = self.post_json(
            {"query": "SigninLogs | count"},
            {"Origin": "https://example.com"},
        )
        self.assertEqual(status, 403)
        status, _headers, _body = self.request(
            "GET",
            "/",
            headers={"Host": "example.com"},
        )
        self.assertEqual(status, 403)
        status, _headers, _body = self.post_json(
            {"query": "SigninLogs | count"},
            {"Host": "example.com"},
        )
        self.assertEqual(status, 403)

    def test_emulator_unavailable_and_engine_errors(self):
        with patch("kql.query", side_effect=kql.KustoUnavailable("not ready")):
            status, _headers, body = self.post_json({"query": "SigninLogs | count"})
        self.assertEqual(status, 503)
        self.assertIn("not ready", json.loads(body)["error"])
        with patch("kql.query", side_effect=RuntimeError("syntax error")):
            status, _headers, body = self.post_json({"query": "SigninLogs | count"})
        self.assertEqual(status, 400)
        self.assertIn("syntax error", json.loads(body)["error"])

    def test_keep_alive_reuses_the_connection(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        for _ in range(2):
            connection.request("GET", "/")
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            response.read()
        connection.close()


if __name__ == "__main__":
    unittest.main()
