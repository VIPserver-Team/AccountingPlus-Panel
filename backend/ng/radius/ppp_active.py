"""Reading the text of a MikroTik's `/ppp active print detail` (RouterOS 6 and 7).

Pure functions, no I/O. ``observations`` keeps only sessions that carry a name, a service and a session-id: nothing is inferred from an address or from the
authentication method. Used by tools/ppp_service_collector.py (text piped in) and by ng.radius.ppp_collector (the timer-driven reader).
"""

import re

PAIR = re.compile(r'([A-Za-z][A-Za-z0-9-]*)=("(?:[^"\\]|\\.)*"|\S*)')
START = re.compile(r"^\s*(\d+)\s+(?:([A-Za-z]+)\s+)?(?=[A-Za-z][A-Za-z0-9-]*=)")


def parse_ppp_active(text: str) -> list[dict]:
    """The records of `/ppp active print detail` (RouterOS 6 and 7): one dict per session with name, service, caller-id, address, session-id and flags."""
    records: list[list[str]] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("Flags:"):
            continue
        if START.match(line):
            records.append([line])
        elif records:
            records[-1].append(line)                                    # a long record wrapped onto the next line
    parsed = []
    for lines in records:
        joined = " ".join(part.strip() for part in lines)
        head = START.match(joined)
        flags = head.group(2) or ""
        fields = {key.lower(): value[1:-1].replace('\\"', '"') if value.startswith('"') else value for key, value in PAIR.findall(joined[head.end():])}
        fields["flags"] = flags
        parsed.append(fields)
    return parsed


def observations(records: list[dict]) -> list[dict]:
    """What is sent: only sessions that carry a name, a service and a session-id. Nothing is inferred from an address or from the authentication method."""
    return [{"acct_session_id": rec["session-id"], "username": rec["name"], "service": rec["service"]}
            for rec in records if rec.get("name") and rec.get("service") and rec.get("session-id")]
