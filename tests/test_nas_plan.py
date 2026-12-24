import hashlib
import hmac
import socket
import threading

from ng.mikrotik.plan import RouterInventory, build_plan
from ng.radius.disconnect_packet import disconnect_request, send_disconnect


def test_plan_never_contains_the_secret_and_blocks_until_the_disconnect_port_is_read():
    inventory = RouterInventory("edge", "7.16.2", "203.0.113.10", True, local_ppp_secrets=2, active_sessions=3,
                                openvpn_server_present=True, sstp_server_present=True, l2tp_server_present=True,
                                ikev2_menu_present=True, wireguard_present=True)
    plan = build_plan("nas-1", inventory, "192.0.2.10")
    rendered = " ".join(step.command_hint + step.detail for step in plan.steps)
    assert "shared" not in rendered.lower() or "not part of this plan" in rendered
    assert "nextgen-radius-secret" not in rendered
    assert "disconnect_port_unverified" in plan.blockers
    assert plan.protocols["openvpn"] == "unverified"
    assert plan.protocols["ikev2"] == "unverified"
    assert plan.protocols["wireguard"] == "separate_from_radius"
    assert plan.ready_to_apply is False
    v6 = build_plan("nas-1", RouterInventory("edge", "6.49.17", "203.0.113.10", True, radius_incoming_port=1700,
                                             openvpn_server_present=True), "192.0.2.10")
    assert v6.protocols["ikev2"] == "blocked_routeros_6"
    assert v6.protocols["wireguard"] == "not_available_on_routeros_6"
    assert any("port=1700" in step.command_hint for step in v6.steps)


def test_disconnect_packet_signs_message_authenticator_and_omits_the_secret():
    secret = b"nextgen-radius-secret"
    packet = disconnect_request(secret, "alice", "s1", "203.0.113.10")
    assert secret not in packet
    assert packet[0] == 40
    zeroed = bytearray(packet)
    zeroed[4:20] = bytes(16)
    zeroed[-16:] = bytes(16)
    assert hmac.new(secret, bytes(zeroed), hashlib.md5).digest() == packet[-16:]
    assert hashlib.md5(bytes(zeroed[:4]) + bytes(16) + packet[20:] + secret).digest() == packet[4:20]


def _router(secret, authentic=True):
    """A UDP listener that answers one Disconnect-Request with an ACK whose Response Authenticator is right or not."""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))

    def answer():
        data, addr = server.recvfrom(4096)
        head = bytes((41, data[1], 0, 20))
        signed = hashlib.md5(head + data[4:20] + secret).digest() if authentic else bytes(16)
        server.sendto(head + signed, addr)

    threading.Thread(target=answer, daemon=True).start()
    return server


def test_send_disconnect_returns_the_reply_code_of_an_authenticated_reply():
    secret = b"nextgen-radius-secret"
    server = _router(secret)
    try:
        assert send_disconnect(secret, "alice", "s1", "127.0.0.1", server.getsockname()[1]) == 41
    finally:
        server.close()


def test_send_disconnect_does_not_believe_a_reply_that_does_not_authenticate():
    secret = b"nextgen-radius-secret"
    server = _router(secret, authentic=False)
    try:
        try:
            send_disconnect(secret, "alice", "s1", "127.0.0.1", server.getsockname()[1], timeout=0.5)
        except TimeoutError:
            return
        raise AssertionError("an unauthenticated reply was taken for an ACK")
    finally:
        server.close()
