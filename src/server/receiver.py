#!/usr/bin/env python3
"""
receiver.py — Local "attacker" receiver for incoming trojan beacons.

A minimal HTTP server that accepts POST /beacon, decrypts the payload,
and prints/logs the contents.  Communicates on localhost only — this is
the server side of the educational demo.

Usage:
    python src/server/receiver.py --key <FERNET_KEY> [--port 4444]

The Fernet key is printed by calculator.py when it starts.
"""

from __future__ import annotations

import argparse
import json
import sys
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

# Make src/trojan/ importable for crypto.py
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "trojan"))

from crypto import decrypt_dict


class BeaconHandler(BaseHTTPRequestHandler):
    key: bytes  # set by serve() before starting

    def log_message(self, *args) -> None:
        pass  # suppress default access log

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/beacon":
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)

        try:
            envelope = json.loads(body)
            payload = decrypt_dict(envelope["data"], self.__class__.key)
            _print_beacon(payload)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')
        except Exception as exc:
            self.send_response(400)
            self.end_headers()
            self.wfile.write(json.dumps({"error": str(exc)}).encode())


def _print_beacon(payload: dict) -> None:
    print(f"\n[+] Beacon received (session={payload.get('session_id', '?')}, "
          f"seq={payload.get('sequence', '?')})")
    sys_info = payload.get("system", {})
    print(f"    Host:     {sys_info.get('hostname', '?')}")
    print(f"    Platform: {sys_info.get('platform', '?')}")
    print(f"    User:     {sys_info.get('username', '?')}")
    print(f"    IP:       {sys_info.get('ip_address', '?')}")
    print(f"    Time:     {payload.get('timestamp', '?')}")


def serve(key: bytes, host: str = "127.0.0.1", port: int = 4444) -> None:
    BeaconHandler.key = key
    server = HTTPServer((host, port), BeaconHandler)
    print(f"[*] Receiver listening on {host}:{port}")
    print("[*] Waiting for beacons...  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Receiver stopped.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Beacon receiver — NullAI Lab")
    parser.add_argument("--key",  required=True, help="Fernet key printed by calculator.py")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4444)
    args = parser.parse_args()
    serve(args.key.encode(), args.host, args.port)


if __name__ == "__main__":
    main()
