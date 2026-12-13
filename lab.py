"""Loopback-only lab web console. The evidence browser works without the Kusto emulator."""

from __future__ import annotations

import argparse
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).parent
HTML = ROOT / "static/index.html"
ICON = ROOT / "static/icon.png"
HOST = "127.0.0.1"
DEFAULT_PORT = 8877
MAX_BODY = 16_000
MAX_ROWS = 500


def parse_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise ValueError(f"port must be an integer, got {value!r}") from exc
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    return port


def env_port() -> int:
    value = os.environ.get("LAB_PORT")
    if value is None:
        return DEFAULT_PORT
    try:
        return parse_port(value)
    except ValueError as exc:
        raise SystemExit(f"Invalid LAB_PORT: {exc}") from exc


PORT = env_port()


class BadRequest(ValueError):
    """A client error with a message that is safe to return to the browser."""


class PayloadTooLarge(BadRequest):
    """The request body exceeds the configured limit."""


class EmulatorUnavailable(RuntimeError):
    """The local Kusto emulator or its client cannot serve the request."""


class Handler(BaseHTTPRequestHandler):
    server_version = "MarketLab/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def send(self, data: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; connect-src 'self'; "
            "object-src 'none'; base-uri 'none'; form-action 'none'; "
            "frame-ancestors 'none'",
        )
        if status >= 400:
            # The request body may not have been consumed (for example 413).
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send(body, "application/json; charset=utf-8", status)

    def send_error_json(self, message: str, status: int) -> None:
        self.send_json({"error": message}, status)

    def permitted_host(self) -> bool:
        port = self.server.server_port
        host = (self.headers.get("Host") or "").strip().lower()
        return host in {f"localhost:{port}", f"127.0.0.1:{port}"}

    def permitted_origin(self) -> bool:
        port = self.server.server_port
        origin = (self.headers.get("Origin") or "").strip().lower()
        return origin in {f"http://localhost:{port}", f"http://127.0.0.1:{port}"}

    def do_GET(self) -> None:
        if not self.permitted_host():
            return self.send(b"Localhost only\n", "text/plain; charset=utf-8", 403)
        if self.path in ("/", "/index.html"):
            try:
                body = HTML.read_bytes()
            except OSError as exc:
                self.log_error("cannot read %s: %s", HTML, exc)
                return self.send(
                    b"static/index.html is missing; restore it from the repository.\n",
                    "text/plain; charset=utf-8",
                    500,
                )
            return self.send(body, "text/html; charset=utf-8")
        if self.path == "/icon.png":
            try:
                body = ICON.read_bytes()
            except OSError as exc:
                self.log_error("cannot read %s: %s", ICON, exc)
                return self.send(
                    b"Brand icon is missing; restore static/icon.png.\n",
                    "text/plain; charset=utf-8",
                    500,
                )
            return self.send(body, "image/png")
        if self.path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            return
        return self.send(b"Not found\n", "text/plain; charset=utf-8", 404)

    def read_query(self) -> str:
        content_type = self.headers.get("Content-Type", "")
        media_type = content_type.split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            raise BadRequest("Content-Type must be application/json.")
        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            raise BadRequest("Content-Length is required.") from None
        if length <= 0:
            raise BadRequest("Request body is empty.")
        if length > MAX_BODY:
            raise PayloadTooLarge(f"Request body exceeds {MAX_BODY} bytes.")
        try:
            obj = json.loads(self.rfile.read(length))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise BadRequest("Request body must be valid JSON.") from None
        if not isinstance(obj, dict):
            raise BadRequest("Request body must be a JSON object.")
        csl = obj.get("query")
        if not isinstance(csl, str) or not csl.strip():
            raise BadRequest("Enter a tabular KQL query.")
        return csl

    def run_query(self, csl: str) -> dict:
        try:
            import kql
        except (ImportError, OSError, ValueError) as exc:
            raise EmulatorUnavailable(
                "Kusto client is unavailable. Restore kql.py, data/schema.json and "
                f"data/counts.json, or use the offline evidence browser. ({exc})"
            ) from exc
        try:
            result = kql.query(csl)
        except kql.KustoUnavailable as exc:
            raise EmulatorUnavailable(str(exc)) from exc
        columns = result.get("columns") if isinstance(result, dict) else None
        rows = result.get("rows") if isinstance(result, dict) else None
        if not isinstance(columns, list) or not isinstance(rows, list):
            raise RuntimeError("Kusto client returned a malformed result.")
        return {
            "columns": columns,
            "rows": rows[:MAX_ROWS],
            "total": len(rows),
        }

    def do_POST(self) -> None:
        if not self.permitted_host() or not self.permitted_origin():
            return self.send(b"Forbidden\n", "text/plain; charset=utf-8", 403)
        if self.path != "/query":
            return self.send(b"Not found\n", "text/plain; charset=utf-8", 404)
        try:
            csl = self.read_query()
            result = self.run_query(csl)
        except PayloadTooLarge as exc:
            return self.send_error_json(str(exc), 413)
        except BadRequest as exc:
            return self.send_error_json(str(exc), 400)
        except ValueError as exc:
            # kql.query uses ValueError for input the engine must not receive.
            return self.send_error_json(str(exc), 400)
        except EmulatorUnavailable as exc:
            return self.send_error_json(str(exc), 503)
        except RuntimeError as exc:
            # Remaining RuntimeErrors come from the engine (for example syntax errors).
            return self.send_error_json(str(exc), 400)
        except OSError as exc:
            self.log_error("Kusto client unavailable: %s", exc)
            return self.send_error_json(
                "Kusto client is unavailable. Check the emulator and the data files.", 503
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            self.log_error("unexpected query error: %r", exc)
            return self.send_error_json("Internal error while processing the query.", 500)
        try:
            self.send_json(result)
        except (TypeError, ValueError) as exc:
            self.log_error("cannot serialise query result: %s", exc)
            self.send_error_json("Kusto returned a result that cannot be displayed.", 500)


def valid_port(value: str) -> int:
    try:
        return parse_port(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    global PORT
    parser = argparse.ArgumentParser(description="MarketLab loopback web console")
    parser.add_argument(
        "--port",
        type=valid_port,
        default=PORT,
        help=f"listen port (default: $LAB_PORT or {DEFAULT_PORT})",
    )
    args = parser.parse_args(argv)
    PORT = args.port
    try:
        server = ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError as exc:
        print(
            f"Cannot listen on {HOST}:{PORT}: {exc}. "
            "Stop the conflicting service or pass --port / set LAB_PORT.",
            file=sys.stderr,
        )
        return 1
    print(f"MarketLab console: http://{HOST}:{PORT}/")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
