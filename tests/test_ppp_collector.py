"""The timer-driven reader of a MikroTik's active PPP sessions (ng.radius.ppp_collector).

What must hold: the only thing ever sent to a router is one constant read-only command, with no shell and key-only login to a pinned host key; a configuration that
could send the token off this host or run something else is refused; one router's failure never affects another; nothing is sent when there is nothing to send; and
the whole chain names the protocol of L2TP, SSTP and OpenVPN sessions through the real endpoint while changing nothing else."""
import json
import subprocess
from types import SimpleNamespace

import pytest

from ng.radius import ppp_collector as pc
from tests.test_session_protocol_annotation import ROUTER, connect, online, ppp_active, snapshot, stop, world
from tests.test_ras_edit_delete import RADIUS, make_nas

KEY = "/var/lib/vpnplus-nextgen/ppp-collector/id_rsa"
HOSTS = "/var/lib/vpnplus-nextgen/ppp-collector/known_hosts"


def router(**over):
    base = {"name": "MIK-Ho3in", "nas_ip": ROUTER, "host": ROUTER, "port": 22, "user": "ng-ro", "key": KEY, "known_hosts": HOSTS, "enabled": True}
    return {**base, **over}


def loaded(tmp_path, raw):
    path = tmp_path / "routers.json"
    path.write_text(json.dumps(raw))
    return pc.load_config(path)


def answer(text="", code=0, error=""):
    return lambda argv, **kwargs: SimpleNamespace(returncode=code, stdout=text, stderr=error)


# ------------------------------------------------------------------------------------------------------------------ the command

def test_the_only_command_sent_to_a_router_is_one_constant_read_only_line_with_no_shell_and_a_key_only_login():
    argv = pc.ssh_argv(_clean(router()))
    assert argv[-1] == "/ppp active print detail without-paging" == pc.COMMAND and argv[-2] == "ng-ro@" + ROUTER
    assert argv[:3] == ["ssh", "-F", "/dev/null"] and "-T" in argv and argv[argv.index("-i") + 1] == KEY and argv[argv.index("-p") + 1] == "22"
    options = {argv[i + 1] for i, item in enumerate(argv) if item == "-o"}
    assert {"BatchMode=yes", "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "IdentitiesOnly=yes", "StrictHostKeyChecking=yes",
            "UserKnownHostsFile=" + HOSTS, "GlobalKnownHostsFile=/dev/null", "ClearAllForwardings=yes", "ForwardAgent=no"} <= options
    assert not any(o.startswith(("HostKeyAlgorithms", "PubkeyAcceptedAlgorithms")) for o in options)         # the SHA-1 allowance is opt-in per router
    legacy = pc.ssh_argv(_clean(router(legacy_ssh_rsa=True)))
    assert "HostKeyAlgorithms=+ssh-rsa" in legacy and "PubkeyAcceptedAlgorithms=+ssh-rsa" in legacy and legacy[-1] == pc.COMMAND
    for item in argv:                                                                    # nothing a shell could act on
        assert not any(c in item for c in ";|&`$<>\n"), item
    assert "ng-ro" not in pc.COMMAND and "MIK-Ho3in" not in " ".join(argv)                           # the router's name is only a label: it is not part of the command line


def _clean(item):
    """A router entry as load_config validates and completes it."""
    import pathlib
    import tempfile
    path = pathlib.Path(tempfile.mkdtemp()) / "routers.json"
    path.write_text(json.dumps({"routers": [item]}))
    return pc.load_config(path)["routers"][0]


def test_it_runs_ssh_without_a_shell_and_without_stdin(monkeypatch):
    seen = {}
    def fake(argv, **kwargs):
        seen.update(argv=argv, kwargs=kwargs)
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    text, reason = pc.read_router(_clean(router()), fake)
    assert (text, reason) == ("", "") and isinstance(seen["argv"], list) and not seen["kwargs"].get("shell")
    assert seen["kwargs"]["stdin"] == subprocess.DEVNULL and seen["kwargs"]["timeout"] == 15


# ------------------------------------------------------------------------------------------------------------------ configuration

@pytest.mark.parametrize("change,message", [
    ({"url": "https://example.com"}, "never leaves this host"), ({"url": "http://10.0.0.5:8080"}, "never leaves this host"),
    ({"url": "http://127.0.0.1.evil.example:8080"}, "never leaves this host"),
])
def test_the_internal_token_can_only_be_sent_to_this_host(tmp_path, change, message):
    with pytest.raises(pc.ConfigError, match=message):
        loaded(tmp_path, {"routers": [], **change})


@pytest.mark.parametrize("change", [
    {"nas_ip": "example.com"}, {"nas_ip": "0.0.0.0"}, {"host": "10.0.0.0/8"}, {"port": 0}, {"port": 70000}, {"port": True}, {"port": "22"},
    {"user": "ng ro"}, {"user": "ng-ro; reboot"}, {"user": ""}, {"key": "relative/key"}, {"known_hosts": "known_hosts"}, {"name": ""}, {"name": "x" * 65},
])
def test_a_router_entry_that_could_run_something_else_or_aim_elsewhere_is_refused(tmp_path, change):
    with pytest.raises(pc.ConfigError):
        loaded(tmp_path, {"routers": [router(**change)]})


def test_configuration_limits_and_defaults(tmp_path):
    with pytest.raises(pc.ConfigError, match="appears twice"):
        loaded(tmp_path, {"routers": [router(name="a"), router(name="b")]})
    with pytest.raises(pc.ConfigError, match="at most"):
        loaded(tmp_path, {"routers": [router(name="r%d" % n, nas_ip="192.0.2.%d" % (n + 1), host="192.0.2.%d" % (n + 1)) for n in range(17)]})
    with pytest.raises(pc.ConfigError, match="not valid JSON"):
        (tmp_path / "bad.json").write_text("{nope")
        pc.load_config(tmp_path / "bad.json")
    with pytest.raises(pc.ConfigError, match="cannot read"):
        pc.load_config(tmp_path / "missing.json")
    cfg = loaded(tmp_path, {"routers": [{"name": "r", "nas_ip": "192.0.2.5", "user": "u", "key": KEY, "known_hosts": HOSTS}]})
    assert cfg["url"] == "http://127.0.0.1:8080" and cfg["routers"][0]["host"] == "192.0.2.5" and cfg["routers"][0]["port"] == 22
    assert cfg["routers"][0]["enabled"] is True and cfg["routers"][0]["legacy_ssh_rsa"] is False        # the SHA-1 allowance is never on by default
    assert loaded(tmp_path, {})["routers"] == []


# ------------------------------------------------------------------------------------------------------------------ L2TP, SSTP, OpenVPN end to end

@pytest.mark.parametrize("service,shown", [("l2tp", "l2tp"), ("sstp", "sstp"), ("ovpn", "openvpn")])
def test_a_pass_names_the_protocol_through_the_real_endpoint_and_changes_nothing_else(service, shown):
    w = world()
    reply, _ = connect(w, "817001a9")
    before = snapshot(w)
    text = ppp_active(("cust-a", service, "0x817001A9", "192.168.191.250"))
    def post(url, token, nas_ip, sessions):
        assert token == "secret-token"
        return w.http.post("/internal/radius/annotate-protocol", headers=RADIUS, json={"nas_ip": nas_ip, "sessions": sessions}).json()
    summaries = pc.collect_once({"url": "http://127.0.0.1:8080", "routers": [_clean(router())]}, run=answer(text), post=post, token="secret-token")
    assert summaries == [{"router": "MIK-Ho3in", "nas_ip": ROUTER, "listed": 1, "sent": 1, "annotated": 1, "outcomes": {"annotated": 1}, "error": ""}]
    assert [s["access_protocol"] for s in online(w)] == [shown] and snapshot(w) == before
    again = pc.collect_once({"url": "http://127.0.0.1:8080", "routers": [_clean(router())]}, run=answer(text), post=post, token="secret-token")
    assert again[0]["annotated"] == 0 and again[0]["outcomes"] == {"unchanged": 1}               # repeated every few seconds: harmless
    stop(w, "817001a9", reply)
    assert online(w) == []


def test_a_reconnect_is_named_on_the_next_pass_and_an_old_listing_never_touches_the_new_session():
    w = world()
    first, _ = connect(w, "817001a9")
    post = lambda url, token, nas_ip, sessions: w.http.post("/internal/radius/annotate-protocol", headers=RADIUS, json={"nas_ip": nas_ip, "sessions": sessions}).json()
    cfg = {"url": "http://127.0.0.1:8080", "routers": [_clean(router())]}
    pc.collect_once(cfg, run=answer(ppp_active(("cust-a", "l2tp", "0x817001A9", "192.168.191.250"))), post=post)
    stop(w, "817001a9", first)
    connect(w, "817001aa")
    assert [s["access_protocol"] for s in online(w)] == [""]                                         # new session, not yet read: Unknown, not a carried-over value
    stale = pc.collect_once(cfg, run=answer(ppp_active(("cust-a", "l2tp", "0x817001A9", "192.168.191.250"))), post=post)
    assert stale[0]["outcomes"] == {"session_closed": 1} and [s["access_protocol"] for s in online(w)] == [""]
    pc.collect_once(cfg, run=answer(ppp_active(("cust-a", "sstp", "0x817001AA", "192.168.63.243"))), post=post)
    assert [s["access_protocol"] for s in online(w)] == ["sstp"]


# ------------------------------------------------------------------------------------------------------------------ failures and limits

def test_one_routers_failure_never_affects_another_and_a_failure_names_nothing():
    first, second = _clean(router(name="down", nas_ip="192.0.2.10", host="192.0.2.10")), _clean(router(name="up", nas_ip="192.0.2.20", host="192.0.2.20"))
    posted = []
    def run(argv, **kwargs):
        if argv[-2].endswith("@192.0.2.10"):
            return SimpleNamespace(returncode=255, stdout="", stderr="ng-ro@192.0.2.10: Permission denied (publickey).\n")
        return SimpleNamespace(returncode=0, stdout=ppp_active(("someone", "sstp", "0x1", "10.0.0.1")), stderr="")
    post = lambda url, token, nas_ip, sessions: posted.append((nas_ip, sessions)) or {"ok": True, "annotated": 1, "results": [{"outcome": "annotated"}]}
    summaries = pc.collect_once({"url": "u", "routers": [first, second]}, run=run, post=post, token="t")
    assert summaries[0]["error"].startswith("ssh exit 255: ng-ro@192.0.2.10: Permission denied (publickey).") and summaries[0]["sent"] == 0
    assert summaries[1]["error"] == "" and summaries[1]["annotated"] == 1 and [p[0] for p in posted] == ["192.0.2.20"]


@pytest.mark.parametrize("run,reason", [
    (lambda argv, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired(argv, 15)), "timeout"),
    (lambda argv, **k: (_ for _ in ()).throw(FileNotFoundError(2, "No such file or directory")), "cannot run ssh"),
    (answer("x" * (pc.MAX_OUTPUT + 1)), "answer too large"),
    (answer("", 255, "REMOTE HOST IDENTIFICATION HAS CHANGED!"), "REMOTE HOST IDENTIFICATION HAS CHANGED"),
])
def test_an_unreadable_router_is_reported_and_nothing_is_sent(run, reason):
    posted = []
    out = pc.collect_once({"url": "u", "routers": [_clean(router())]}, run=run, post=lambda *a: posted.append(a), token="t")
    assert reason in out[0]["error"] and posted == [] and out[0]["sent"] == 0


def test_nothing_is_sent_when_there_is_nothing_to_send_or_for_a_dry_run_or_a_disabled_router():
    posted, ran = [], []
    post = lambda *a: posted.append(a) or {"ok": True, "annotated": 0, "results": []}
    cfg = {"url": "u", "routers": [_clean(router())]}
    assert pc.collect_once(cfg, run=answer("Flags: R - radius \n"), post=post, token="t")[0]["sent"] == 0 and posted == []
    text = ppp_active(("a", "l2tp", "0x1", "10.0.0.1"))
    dry = pc.collect_once(cfg, run=answer(text), post=post, token="t", dry_run=True)
    assert (dry[0]["listed"], dry[0]["sent"], dry[0]["annotated"]) == (1, 1, 0) and posted == []
    off = {"url": "u", "routers": [_clean(router(enabled=False))]}
    out = pc.collect_once(off, run=lambda *a, **k: ran.append(1), post=post, token="t")
    assert out[0]["error"] == "disabled" and ran == [] and posted == []                               # a disabled router is not even contacted


def test_a_long_list_is_sent_in_chunks_the_endpoint_accepts():
    rows = [("user%d" % n, "l2tp", "0x%X" % (0x81700000 + n), "10.0.%d.%d" % (n // 250, n % 250 + 1)) for n in range(1200)]
    sizes = []
    post = lambda url, token, nas_ip, sessions: sizes.append(len(sessions)) or {"ok": True, "annotated": 0, "results": [{"outcome": "no_session"}] * len(sessions)}
    out = pc.collect_once({"url": "u", "routers": [_clean(router())]}, run=answer(ppp_active(*rows)), post=post, token="t")
    assert sizes == [500, 500, 200] and out[0]["outcomes"] == {"no_session": 1200}


def test_a_refusal_or_an_unreachable_accountingplus_is_reported_not_raised():
    text = ppp_active(("a", "l2tp", "0x1", "10.0.0.1"))
    cfg = {"url": "u", "routers": [_clean(router())]}
    refused = pc.collect_once(cfg, run=answer(text), post=lambda *a: {"ok": False, "reason": "unknown_nas"}, token="t")
    assert refused[0]["error"] == "AccountingPlus refused: unknown_nas"
    def down(*a):
        raise pc.urllib.error.URLError("connection refused")
    assert "could not reach AccountingPlus" in pc.collect_once(cfg, run=answer(text), post=down, token="t")[0]["error"]


def test_the_token_never_appears_in_the_command_or_in_what_is_printed(tmp_path, capsys, monkeypatch):
    token_file = tmp_path / "radius.token"
    token_file.write_text("super-secret-token\n")
    path = tmp_path / "routers.json"
    path.write_text(json.dumps({"token_file": str(token_file), "routers": [router()]}))
    seen = []
    monkeypatch.setattr(pc, "read_router", lambda r, run=None: (ppp_active(("a", "l2tp", "0x1", "10.0.0.1")), ""))
    monkeypatch.setattr(pc, "post_annotations", lambda url, token, nas_ip, sessions: seen.append(token) or {"ok": True, "annotated": 0, "results": []})
    assert pc.main(["--config", str(path)]) == 0
    assert seen == ["super-secret-token"]                                                            # used for the request header only
    assert "super-secret-token" not in capsys.readouterr().out and "super-secret-token" not in " ".join(pc.ssh_argv(_clean(router())))


def test_the_command_line_entry_point(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(pc, "read_router", lambda r, run=None: (None, "timeout"))                    # no test ever opens a real connection
    assert pc.main(["--config", str(tmp_path / "absent.json")]) == 2
    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"routers": []}))
    assert pc.main(["--config", str(empty)]) == 0
    enabled = tmp_path / "enabled.json"
    enabled.write_text(json.dumps({"token_file": str(tmp_path / "no-token"), "routers": [router()]}))
    assert pc.main(["--config", str(enabled)]) == 2                                                  # an enabled router and no readable token: refuse before contacting anything
    assert pc.main(["--config", str(enabled), "--dry-run"]) == 1                                    # a dry run needs no token; the unreadable router is reported and exits 1
    assert '"error": "timeout"' in capsys.readouterr().out
