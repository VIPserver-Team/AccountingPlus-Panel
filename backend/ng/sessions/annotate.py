"""Name the VPN protocol of a session from the router's own list of active PPP sessions.

Why this exists: on RouterOS 6.49 the RADIUS packets name no service (Called-Station-Id carries the router's own address, NAS-Port-Type is Virtual or Async,
there is no NAS-Port-Id or Connect-Info), so ``classify_access_protocol`` finds nothing. The router does know: ``/ppp active`` lists ``service`` (l2tp, sstp,
ovpn) next to ``session-id``, which is the Acct-Session-Id of the same session.

This is METADATA ONLY. It can set one column of a session that already exists. It cannot open, close, bill, move or release anything: it is not
``reconcile`` (which closes sessions the router does not list). A session is matched by NAS identity and Acct-Session-Id; the username must agree as a
consistency check, never as the key; and a value already on the session is never overwritten. Anything that does not match exactly is reported and left alone.
"""

import ipaddress

from ng.radius.protocol import router_service_name


def _ip(value) -> str:
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError:
        return ""


def annotate_ipsec_peers(store, nas_id: str, peers: list[dict]) -> list[dict]:
    """IKEv2 is not in `/ppp active`, so the router's own list of established IPsec peers names it instead. A peer has no Acct-Session-Id; it is matched by the two facts
    RADIUS accounting also carries: the address mode-config assigned (Framed-IP-Address) and the address it connects from (Calling-Station-Id). BOTH must equal one open
    session of this router, and exactly one session may match. Same guarantees as above: metadata only, an existing value is never overwritten, nothing is opened or closed."""
    results = []
    with store.atomic():
        for peer in peers:
            address, caller = _ip(peer.get("address")), _ip(peer.get("caller_id"))
            outcome = {"address": address, "caller_id": caller, "service": "ikev2", "outcome": ""}
            results.append(outcome)
            if not address or not caller:
                outcome["outcome"] = "peer_incomplete"
                continue
            matches = [s for s in store.open_by_address(nas_id, address) if _ip(s.calling_station_id) == caller]
            if not matches:
                outcome["outcome"] = "no_session"
            elif len(matches) > 1:
                outcome["outcome"] = "ambiguous"
            elif matches[0].access_protocol == "ikev2":
                outcome["outcome"] = "unchanged"
            elif matches[0].access_protocol:
                outcome["outcome"] = "conflict"
            else:
                store.set_access_protocol(matches[0].id, "ikev2")
                outcome["outcome"] = "annotated"
    return results


def session_id_candidates(raw) -> list[str]:
    """RouterOS writes session-id as 0x817001A9 in `/ppp active` and sends Acct-Session-Id as 817001a9: the same number in two spellings."""
    text = str(raw or "").strip().strip('"')
    if not text:
        return []
    bare = text[2:] if text.lower().startswith("0x") else text
    spellings = [text, bare, bare.lower(), bare.upper()]
    if text.isdigit():
        # a decimal spelling of the same number: tried after the spellings as given, and still guarded by the username, address and caller-id checks
        number = int(text)
        spellings += [format(number, "x"), format(number, "08x"), format(number, "X"), format(number, "08X")]
    seen: list[str] = []
    for spelling in spellings:
        if spelling and spelling not in seen:
            seen.append(spelling)
    return seen


def annotate_protocol(store, nas_id: str, observed: list[dict]) -> list[dict]:
    results = []
    with store.atomic():
        boot_id = store.boot_id(nas_id)
        for item in observed:
            raw_id = item.get("acct_session_id")
            username = str(item.get("username") or "")
            service = router_service_name(item.get("service"))
            outcome = {"acct_session_id": str(raw_id or ""), "username": username, "service": str(item.get("service") or ""), "outcome": ""}
            results.append(outcome)
            if not service:
                outcome["outcome"] = "unknown_service"
                continue
            session = None
            for candidate in session_id_candidates(raw_id):
                session = store.find_session(nas_id, boot_id, candidate)
                if session is not None:
                    break
            if session is None:
                outcome["outcome"] = "no_session"
                continue
            if session.state == "closed":
                outcome["outcome"] = "session_closed"
                continue
            if username != session.username:
                outcome["outcome"] = "username_mismatch"
                continue
            address, caller = str(item.get("address") or ""), str(item.get("caller_id") or "")
            if address and session.framed_ip and address != session.framed_ip:
                outcome["outcome"] = "address_mismatch"                 # the same id and name but another address: not this session
                continue
            if caller and session.calling_station_id and caller != session.calling_station_id:
                outcome["outcome"] = "caller_mismatch"
                continue
            if session.access_protocol == service:
                outcome["outcome"] = "unchanged"
            elif session.access_protocol:
                outcome["outcome"] = "conflict"                  # the packets named another protocol: neither is overwritten
            else:
                store.set_access_protocol(session.id, service)
                outcome["outcome"] = "annotated"
    return results
