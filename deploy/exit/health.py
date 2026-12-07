#!/usr/bin/env python3
"""Tiny health endpoint for the Umbra exit.

Binds only to the WireGuard address passed by the entrypoint. Returns the
compact JSON body {"status":"ok"} on GET/HEAD /healthz.
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OK_BODY = json.dumps({"status": "ok"}, separators=(",", ":")).encode("ascii")
NOT_FOUND = b'{"error":"not found"}'


class Handler(BaseHTTPRequestHandler):
    server_version = "umbra-exit-health"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        self._reply(send_body=True)

    def do_HEAD(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        self._reply(send_body=False)

    def _reply(self, *, send_body: bool) -> None:
        if self.path != "/healthz":
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(NOT_FOUND)))
            self.end_headers()
            if send_body:
                self.wfile.write(NOT_FOUND)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(OK_BODY)))
        self.end_headers()
        if send_body:
            self.wfile.write(OK_BODY)

    def log_message(self, fmt: str, *args: object) -> None:
        # Health checks every 15s would otherwise fill the log with noise.
        pass


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", required=True)
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    if args.bind in {"", "0.0.0.0", "::", "[::]"}:
        sys.exit("refusing to bind the health endpoint to a wildcard address")
    if not 1 <= args.port <= 65535:
        sys.exit("port must be between 1 and 65535")

    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    server.daemon_threads = True
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
