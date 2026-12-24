#!/usr/bin/env python3
"""FreeRADIUS ntlm_auth stand-in.

FreeRADIUS derives the MSCHAPv2 challenge and asks this program for the NT key.
The key is printed only after AccountingPlus accepts the same response. It is
not written to a file or to the audit log.
"""

import json
import sys
import urllib.request
from pathlib import Path


def _arg(name: str) -> str:
    prefix = f"--{name}="
    for item in sys.argv[1:]:
        if item.startswith(prefix):
            return item[len(prefix):]
    return ""


def _clean(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        text = text[1:-1]
    if text.lower().startswith("0x"):
        text = text[2:]
    return text.replace(" ", "").replace(":", "")


def main() -> int:
    username = _clean(_arg("username"))
    challenge = _clean(_arg("challenge"))
    nt_response = _clean(_arg("nt-response"))
    peer = _clean(_arg("peer-challenge"))
    nas_ip = _clean(_arg("nas-ip")) or "203.0.113.246"
    calling = _clean(_arg("calling-station")) or f"{nas_ip}|{username}"
    acct_session = _clean(_arg("acct-session"))
    if not username or not challenge or not nt_response:
        sys.stdout.write("NT_STATUS_UNSUCCESSFUL: Failure (0x1)\n")
        return 1
    mschap = {"nt_response_hex": nt_response}
    if len(challenge) == 32 and len(peer) == 32:
        mschap["auth_challenge_hex"] = challenge
        mschap["peer_challenge_hex"] = peer
    elif len(challenge) == 16:
        mschap["derived_challenge_hex"] = challenge
    else:
        sys.stdout.write("NT_STATUS_UNSUCCESSFUL: Failure (0x1)\n")
        return 1
    token = Path("/etc/vpnplus-nextgen/radius.token").read_text().strip()
    body = {
        "username": username,
        "auth_type": "eap-mschapv2",
        "nas_ip": nas_ip,
        "calling_station_id": calling,
        "acct_session_id": acct_session,
        "include_nt_key": True,
        "mschap": mschap,
    }
    request = urllib.request.Request(
        "http://127.0.0.1:8080/internal/radius/authorize",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "X-NG-Radius-Token": token},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = json.loads(response.read().decode())
    except Exception:
        sys.stdout.write("NT_STATUS_UNSUCCESSFUL: Failure (0x1)\n")
        return 1
    key = payload.get("nt_key_hex")
    if payload.get("decision") != "accept" or not isinstance(key, str) or len(key) != 32:
        sys.stdout.write("NT_STATUS_UNSUCCESSFUL: Failure (0x1)\n")
        return 1
    if "--attributes" in sys.argv:
        sys.stdout.write(f"NT-Password := 0x{key}\n")
        sys.stdout.write("MS-CHAP-Use-NTLM-Auth := No\n")
        session_class = payload.get("class") or ""
        if session_class:
            # Class is a reply attribute. FreeRADIUS keeps this copy on the
            # control list and post-auth moves it into the Access-Accept.
            sys.stdout.write(f'Tmp-String-0 := "{session_class}"\n')
        interim = payload.get("interim_seconds")
        if isinstance(interim, int) and interim > 0:
            sys.stdout.write(f"Tmp-Integer-0 := {interim}\n")
        return 0
    sys.stdout.write("NT_STATUS_OK: Success (0x0)\n")
    sys.stdout.write(f"NT_KEY: {key}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
