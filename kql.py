"""Local Kusto emulator client and idempotent dataset loader (Python standard library)."""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).parent
DEFAULT_URL = "http://127.0.0.1:8080"
DEFAULT_DB = "SocLab"


def env_float(name, default):
    value = os.environ.get(name)
    if value is None:
        return default
    try:
        number = float(value)
    except ValueError as exc:
        raise SystemExit(f"{name} must be a number, got {value!r}") from exc
    if number <= 0:
        raise SystemExit(f"{name} must be greater than zero")
    return number


BASE = os.environ.get("KUSTO_URL", DEFAULT_URL).strip().rstrip("/")
DB = os.environ.get("KUSTO_DB", DEFAULT_DB).strip()
if not BASE:
    raise SystemExit("KUSTO_URL must not be empty")
if not DB:
    raise SystemExit("KUSTO_DB must not be empty")
TIMEOUT = env_float("KUSTO_TIMEOUT", 60.0)
READY_TIMEOUT = env_float("KUSTO_READY_TIMEOUT", 120.0)

SCHEMA = json.loads((ROOT / "data/schema.json").read_text())
COUNTS = json.loads((ROOT / "data/counts.json").read_text())

# Loopback calls must not go through an ambient HTTP proxy.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_USE_DEFAULT_DB = object()


class KustoUnavailable(RuntimeError):
    """The emulator cannot be reached or is not ready yet."""


def _http_error_body(exc):
    try:
        return exc.read().decode("utf-8", errors="replace")[:2000]
    except OSError:
        return ""
    finally:
        exc.close()


def request(csl, db=_USE_DEFAULT_DB, mgmt=False):
    if db is _USE_DEFAULT_DB:
        db = DB
    payload = {"csl": csl}
    if db:
        payload["db"] = db
    req = urllib.request.Request(
        BASE + ("/v1/rest/mgmt" if mgmt else "/v1/rest/query"),
        json.dumps(payload).encode(),
        {"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with _OPENER.open(req, timeout=TIMEOUT) as res:
            body = res.read()
    except urllib.error.HTTPError as exc:
        message = f"Kusto HTTP {exc.code}: {_http_error_body(exc)}"
        if exc.code in {502, 503, 504}:
            raise KustoUnavailable(message) from exc
        raise RuntimeError(message) from exc
    except urllib.error.URLError as exc:
        raise KustoUnavailable(f"Kusto unreachable at {BASE}: {exc.reason}") from exc
    except (TimeoutError, OSError) as exc:
        raise KustoUnavailable(f"Kusto unreachable at {BASE}: {exc}") from exc
    try:
        ret = json.loads(body)
    except ValueError as exc:
        preview = body[:200].decode("utf-8", errors="replace")
        raise RuntimeError(f"Kusto returned a non-JSON response: {preview}") from exc
    if not isinstance(ret, dict):
        raise RuntimeError("Kusto returned an unexpected JSON document")
    if "error" in ret:
        raise RuntimeError(str(ret["error"]))
    if ret.get("Exceptions"):
        raise RuntimeError(str(ret["Exceptions"]))
    tables = ret.get("Tables", [])
    if not isinstance(tables, list) or not tables:
        raise RuntimeError("No tables returned by engine")
    return tables


def _first_token(csl):
    """Return the first KQL token, ignoring leading whitespace and comments."""
    csl = csl.lstrip("\ufeff")
    index = 0
    while index < len(csl):
        while index < len(csl) and csl[index].isspace():
            index += 1
        if csl.startswith("//", index):
            newline = csl.find("\n", index)
            index = len(csl) if newline == -1 else newline + 1
            continue
        if csl.startswith("/*", index):
            end = csl.find("*/", index + 2)
            index = len(csl) if end == -1 else end + 2
            continue
        break
    return csl[index : index + 1]


def query(csl):
    if not isinstance(csl, str) or not csl.strip():
        raise ValueError("Enter a tabular KQL query.")
    if _first_token(csl) == ".":
        raise ValueError("Enter a tabular KQL query, not a management command.")
    tables = request(csl)
    table = tables[0]
    if not isinstance(table, dict):
        raise RuntimeError("Kusto returned a malformed result table")
    columns = table.get("Columns")
    rows = table.get("Rows")
    if not isinstance(columns, list) or not isinstance(rows, list):
        raise RuntimeError("Kusto returned a malformed result table")
    try:
        names = [str(column["ColumnName"]) for column in columns]
    except (KeyError, TypeError) as exc:
        raise RuntimeError("Kusto returned a malformed result table") from exc
    return {"columns": names, "rows": rows}


def mgmt(csl, db=_USE_DEFAULT_DB):
    return request(csl, db, True)


def ready(timeout=None):
    timeout = READY_TIMEOUT if timeout is None else timeout
    deadline = time.monotonic() + timeout
    last_error = None
    while True:
        try:
            mgmt(".show cluster", None)
            return
        except (OSError, RuntimeError, ValueError) as exc:
            if last_error is None:
                print(
                    f"Waiting for Kusto at {BASE} (timeout {timeout:.0f}s)...",
                    file=sys.stderr,
                    flush=True,
                )
            last_error = exc
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(2, remaining))
    raise RuntimeError(
        f"Emulator did not become ready within {timeout:.0f}s at {BASE}: {last_error}. "
        "Check 'docker compose ps' and 'docker compose logs kusto'."
    )


def _scalar(csl):
    try:
        return query(csl)["rows"][0][0]
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError("Kusto returned a malformed scalar result") from exc


def _integer(csl):
    try:
        return int(_scalar(csl))
    except (TypeError, ValueError) as exc:
        raise RuntimeError("Kusto returned a non-integer scalar result") from exc


def _count(table):
    return _integer(f"{table} | count")


def _validate_nulls():
    checks = {"UrlClickEvents": "IsClickedThrough", "LabChangeLog": "Approved"}
    for table, column in checks.items():
        if table not in SCHEMA or SCHEMA[table].get(column) != "bool":
            continue
        invalid = _integer(f"{table} | where isnull({column}) or gettype({column}) != 'bool' | count")
        if invalid:
            raise RuntimeError(
                f"{table}.{column}: {invalid} null or non-boolean values after ingestion; "
                "check the ingest CSV and recreate the lab database."
            )


def seed():
    ready()
    databases = mgmt(".show databases", None)[0]
    names = {str(row[0]).lower() for row in databases["Rows"]}
    if DB.lower() not in names:
        mgmt(
            f'.create database {DB} persist '
            f'(@"/kustodata/dbs/{DB}/md", @"/kustodata/dbs/{DB}/data")',
            None,
        )
    for table, columns in SCHEMA.items():
        definition = ", ".join(f"{name}:{kind}" for name, kind in columns.items())
        mgmt(f".create-merge table {table}({definition})")
        current = _count(table)
        expected = COUNTS[table]
        if current == 0:
            mgmt(f'.ingest into table {table}(@"/labdata/{table}.ingest.csv")')
            # Ingestion is asynchronous; poll until the expected rows appear.
            deadline = time.monotonic() + 20
            current = _count(table)
            while current < expected and time.monotonic() < deadline:
                time.sleep(1)
                current = _count(table)
        if current != expected:
            raise RuntimeError(
                f"{table}: got {current}, expected {expected}. "
                "No further ingestion; inspect the lab container before resetting."
            )
        print(f"{table}: {current}/{expected}")
    _validate_nulls()
    print("Dataset verified.")


def check():
    ready()
    for table, expected in COUNTS.items():
        actual = _count(table)
        print(table, actual, "expected", expected)
        if actual != expected:
            raise RuntimeError(f"{table}: count mismatch")
    _validate_nulls()
    print("Dataset verified.")


def positive_float(value):
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"must be a number, got {value!r}") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def main(argv=None):
    global BASE, DB, TIMEOUT, READY_TIMEOUT
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["seed", "query", "check"])
    parser.add_argument("file", nargs="?")
    parser.add_argument("--base", help=f"Kusto endpoint (default: {DEFAULT_URL})")
    parser.add_argument("--db", help=f"Database name (default: {DEFAULT_DB})")
    parser.add_argument(
        "--timeout",
        type=positive_float,
        help=f"Request timeout in seconds (default: {TIMEOUT:g})",
    )
    parser.add_argument(
        "--ready-timeout",
        type=positive_float,
        help=f"Startup wait in seconds (default: {READY_TIMEOUT:g})",
    )
    args = parser.parse_args(argv)
    if args.base:
        BASE = args.base.rstrip("/")
    if args.db:
        DB = args.db
    if args.timeout is not None:
        TIMEOUT = args.timeout
    if args.ready_timeout is not None:
        READY_TIMEOUT = args.ready_timeout
    try:
        if args.action == "seed":
            seed()
        elif args.action == "check":
            check()
        else:
            out = query(Path(args.file).read_text() if args.file else sys.stdin.read())
            print(json.dumps(out, indent=2, ensure_ascii=False))
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
