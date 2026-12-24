"""Name the VPN only when the NAS itself names the service.

MikroTik puts the PPP service in Called-Station-Id (`l2tp`, `sstp`, `ovpn`,
`pptp`, `pppoe`). NAS-Port-Type Virtual and Service-Type Framed only mean a
PPP session, so they stay unknown. Group permissions are not evidence.
"""

import ipaddress

_SERVICES = {
    "l2tp": "l2tp",
    "sstp": "sstp",
    "ovpn": "openvpn",
    "openvpn": "openvpn",
    "pptp": "pptp",
    "pppoe": "pppoe",
    "ikev2": "ikev2",
    "ike": "ikev2",
}


def classify_access_protocol(*, called_station_id: str = "", nas_port_id: str = "",
                             connect_info: str = "", nas_port_type: str = "",
                             service_type: str = "") -> str:
    for raw in (called_station_id, nas_port_id, connect_info):
        found = _service_name(raw)
        if found:
            return found
    del nas_port_type, service_type
    return ""


def _service_name(raw: str) -> str:
    text = (raw or "").strip().strip('"').lower()
    if not text or _address(text):
        return ""
    token = text.replace("<", " ").replace(">", " ").split()[0]
    token = token.split(":")[0].split("/")[0].split("|")[0].strip("<>")
    if token in _SERVICES:
        return _SERVICES[token]
    for key, value in _SERVICES.items():
        if token.startswith(key + "-") or token.startswith(key + "_"):
            return value
    return ""


def _address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


# What a MikroTik names in `/ppp active` (column `service`). Exact words only: anything else ("async", "isdn", an empty value) names no protocol here.
_ROUTER_SERVICES = {"l2tp": "l2tp", "sstp": "sstp", "ovpn": "openvpn", "pptp": "pptp", "pppoe": "pppoe"}


def router_service_name(raw) -> str:
    """The protocol a router's own active-session list names, or "" when it names none we know. No prefix matching, no guessing."""
    return _ROUTER_SERVICES.get(str(raw or "").strip().strip('"').lower(), "")
