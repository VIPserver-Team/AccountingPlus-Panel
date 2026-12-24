"""Version-aware NextGen plan for one MikroTik.

The plan describes intended changes. It does not connect to a router and it
does not contain the RADIUS shared secret. A protocol is unverified until a
real tunnel passes the acceptance script. Command presence is not support.
"""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class RouterInventory:
    identity: str
    version: str
    management_address: str
    api_reachable: bool
    radius_incoming_port: int | None = None
    radius_incoming_accept: bool | None = None
    local_ppp_secrets: int = 0
    active_sessions: int = 0
    openvpn_server_present: bool | None = None
    sstp_server_present: bool | None = None
    l2tp_server_present: bool | None = None
    ikev2_menu_present: bool | None = None
    wireguard_present: bool | None = None


@dataclass(frozen=True)
class PlanStep:
    action: str
    detail: str
    command_hint: str


@dataclass
class NasPlan:
    routeros_major: int | None
    steps: list[PlanStep] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    protocols: dict[str, str] = field(default_factory=dict)

    @property
    def ready_to_apply(self) -> bool:
        return not self.blockers and self.routeros_major in {6, 7}


def major_of(version: str) -> int | None:
    head = (version or "").split(".", 1)[0]
    if not head.isdigit():
        return None
    return int(head)


def build_plan(nas_id: str, inventory: RouterInventory, radius_server_ip: str, interim: str = "2m") -> NasPlan:
    major = major_of(inventory.version)
    plan = NasPlan(routeros_major=major)
    if not inventory.api_reachable:
        plan.blockers.append("management_unreachable")
    if major not in {6, 7}:
        plan.blockers.append("unsupported_routeros")
        return plan
    if inventory.local_ppp_secrets:
        plan.warnings.append("local_ppp_secrets_present")
    if inventory.active_sessions:
        plan.warnings.append("unrelated_sessions_present")
    plan.warnings.append("do_not_change_management_ip_default_route_or_management_firewall")
    tag = f"vpnplus-ng:{nas_id}"
    plan.steps.append(PlanStep(
        "add_radius_client",
        "Add a RADIUS client for NextGen. The shared secret is applied from the secret store at execution time and is not part of this plan.",
        f"/radius add address={radius_server_ip} service=ppp,login timeout=3s comment={tag}",
    ))
    plan.steps.append(PlanStep(
        "enable_ppp_accounting",
        "Use RADIUS for PPP AAA and request interim updates.",
        f"/ppp aaa set use-radius=yes accounting=yes interim-update={interim}",
    ))
    if inventory.radius_incoming_port is None:
        plan.blockers.append("disconnect_port_unverified")
        plan.warnings.append("read /radius incoming before Disconnect; RouterOS commonly uses port 1700")
    else:
        plan.steps.append(PlanStep(
            "enable_disconnect_listener",
            f"Accept Disconnect-Request on the port this router already reports ({inventory.radius_incoming_port}).",
            f"/radius incoming set accept=yes port={inventory.radius_incoming_port}",
        ))
    plan.protocols["openvpn"] = _service_state(major, inventory.openvpn_server_present, allow_v6=True)
    plan.protocols["sstp"] = _service_state(major, inventory.sstp_server_present, allow_v6=True)
    plan.protocols["l2tp"] = _service_state(major, inventory.l2tp_server_present, allow_v6=True)
    if major == 6:
        plan.protocols["ikev2"] = "blocked_routeros_6"
    else:
        plan.protocols["ikev2"] = "unverified" if inventory.ikev2_menu_present else "blocked_until_menu_readback"
    plan.protocols["wireguard"] = "separate_from_radius" if major == 7 else "not_available_on_routeros_6"
    return plan


def _service_state(major: int, present: bool | None, allow_v6: bool) -> str:
    if major == 6 and not allow_v6:
        return "blocked_routeros_6"
    if present is not True:
        return "blocked_until_service_readback"
    return "unverified"
