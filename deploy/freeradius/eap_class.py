#!/usr/bin/env python3
"""Put the leased session id on the outer EAP Access-Accept.

EAP-MSCHAPv2 runs the password check on an inner request. Attributes set
there do not reach the Access-Accept. This lookup runs in outer post-auth
and prints the one holding session for that user.
"""

import json
import sys
import urllib.request
from pathlib import Path


def _arg(name: str) -> str:
    prefix = f"--{name}="
    for item in sys.argv[1:]:
        if item.startswith(prefix):
            return item[len(prefix):].strip().strip('"')
    return ""


def main() -> int:
    username = _arg("username")
    nas_ip = _arg("nas-ip")
    if not username or not nas_ip:
        return 0
    token = Path("/etc/vpnplus-nextgen/radius.token").read_text().strip()
    request = urllib.request.Request(
        "http://127.0.0.1:8080/internal/radius/session-class",
        data=json.dumps({"username": username, "nas_ip": nas_ip}).encode(),
        headers={"Content-Type": "application/json", "X-NG-Radius-Token": token},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = json.loads(response.read().decode())
    except Exception:
        return 0
    session_class = payload.get("class") or ""
    if payload.get("ok") is not True or not session_class:
        return 0
    sys.stdout.write(f'Class := "{session_class}"\n')
    interim = payload.get("interim_seconds")
    if isinstance(interim, int) and interim > 0:
        sys.stdout.write(f"Acct-Interim-Interval := {interim}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
