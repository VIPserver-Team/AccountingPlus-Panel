"""FRP egress engine against a fake pair of hosts: ownership, rollback, health, lifecycle and exit replacement."""
import pytest

from ng.tunnels import frp_egress as frp
from tests.tunnel_fakes import pair

TID = "8b2910ac7f784e8e80c6adee44e36a4d"
TOKEN = "tok-" + "x" * 40
NOW = lambda _s: None


def spec(**kw):
    control, proxy = frp.derived_ports(TID)
    base = dict(tunnel_id=TID, source_host="203.0.113.10", exit_host="198.51.100.20", control=control, proxy=proxy, token=TOKEN)
    base.update(kw)
    return frp.Spec(**base)


def layout():
    return frp.layout(spec())


def installed():
    net, source, exit_ = pair()
    out = frp.install(source, exit_, spec())
    assert out.ok, out
    return net, source, exit_


def test_plan_lists_every_step_and_never_shows_the_token():
    steps = frp.plan(spec())
    text = str(steps)
    assert TOKEN not in text and "[REDACTED]" in text
    assert [s["step"] for s in steps][0] == "preflight" and steps[-1]["step"] == "rollback"
    assert "127.0.0.1" in text                                                    # the proxy is loopback only


def test_install_creates_owned_files_units_and_keeps_secrets_off_the_command_line():
    net, source, exit_ = installed()
    l = layout()
    for host, binary in ((source, "frps"), (exit_, "frpc")):
        assert host.files[l.directory + "/owner"] == l.id
        assert host.files[l.unit_path] == frp.unit(l.directory, binary, binary + ".toml")
        assert l.unit in host.active and l.unit in host.enabled
        assert not any(TOKEN in command for command in host.log), "token leaked into a command line"
    assert TOKEN in source.files[l.directory + "/frps.toml"] and TOKEN in exit_.files[l.directory + "/frpc.toml"]
    assert exit_.files[l.directory + "/server.crt"] == source.files[l.directory + "/server.crt"]   # the exit trusts the source's own cert
    assert "server.key" not in "".join(exit_.files)                                                  # the private key stays on the source
    assert 'proxyBindAddr = "127.0.0.1"' in source.files[l.directory + "/frps.toml"]


def test_install_is_idempotent_and_keeps_the_certificate():
    net, source, exit_ = installed()
    cert = source.files[layout().directory + "/server.crt"]
    again = frp.install(source, exit_, spec())
    assert again.ok and source.files[layout().directory + "/server.crt"] == cert
    assert [p for p in source.files if p.endswith(".rollback")], "the replaced configuration was kept beside it"


def test_a_directory_or_unit_that_is_not_ours_is_never_touched_and_nothing_changes_on_the_other_host():
    net, source, exit_ = pair()
    l = layout()
    exit_.dirs.add(l.directory)
    exit_.files[l.directory + "/owner"] = "someone-else"
    out = frp.install(source, exit_, spec())
    assert (out.ok, out.reason) == (False, "egress_ownership_unproven")
    assert not any(c.startswith(": prepare") or c.startswith(": write") for c in source.log)
    net2, source2, exit2 = pair()
    exit2.files[l.unit_path] = "[Unit]\nDescription=other\n"
    assert frp.install(source2, exit2, spec()).reason == "egress_unit_ownership_unproven"
    net3, source3, exit3 = pair()
    source3.symlinks.add(l.directory)
    assert frp.install(source3, exit3, spec()).reason == "egress_ownership_unproven"


def test_port_collision_and_bad_input_are_refused_before_any_change():
    net, source, exit_ = pair()
    source.listening.add(layout().proxy)
    assert frp.install(source, exit_, spec()).reason == "egress_port_collision"
    assert not any(c.startswith(": prepare") for c in source.log + exit_.log)
    assert frp.install(source, exit_, spec(exit_host="203.0.113.10")).reason == "egress_requires_separate_hosts"
    assert frp.install(source, exit_, spec(control=5000, proxy=5000)).reason == "egress_invalid_ports"
    assert frp.install(source, exit_, spec(token="")).reason == "egress_token_missing"


@pytest.mark.parametrize("tag,reason", [("download", "egress_download_failed"), ("cert", "egress_certificate_failed"),
                                        ("verify", "egress_config_invalid"), ("enable", "egress_service_failed")])
def test_a_failed_first_install_is_rolled_back_on_both_hosts(tag, reason):
    net, source, exit_ = pair()
    (exit_ if tag in {"download", "enable"} else source).fail[tag] = 1
    out = frp.install(source, exit_, spec())
    assert (out.ok, out.reason) == (False, reason)
    assert sorted(out.rolled_back) == ["exit", "source"] and out.rollback_failed == []
    for host in (source, exit_):
        assert not host.files and not host.dirs and not host.active                 # nothing is left behind


def test_a_failed_retry_does_not_remove_an_installation_that_already_existed():
    net, source, exit_ = installed()
    exit_.fail["verify"] = 1
    out = frp.install(source, exit_, spec())
    assert out.reason == "egress_config_invalid" and out.rolled_back == []
    assert source.files[layout().directory + "/owner"] == layout().id               # the working side is intact


def test_rollback_failures_are_reported_not_hidden():
    net, source, exit_ = pair()
    exit_.fail["enable"] = 1
    source.fail["remove"] = 1
    out = frp.install(source, exit_, spec())
    assert out.rolled_back == ["exit"] and out.rollback_failed == ["source"]


def test_health_requires_the_foreign_address_through_the_proxy():
    net, source, exit_ = installed()
    ok = frp.health(source, exit_, spec(), sleep=NOW)
    assert ok.ok and ok.checks["observed_exit_ip"] == "198.51.100.20" and ok.checks["foreign_egress_verified"]
    net.mismatch = True
    bad = frp.health(source, exit_, spec(), sleep=NOW)
    assert (bad.ok, bad.reason) == (False, "egress_public_identity_mismatch") and not bad.checks["foreign_egress_verified"]
    net.mismatch = False
    net.control_open = False
    assert frp.health(source, exit_, spec(), sleep=NOW).reason == "egress_control_unreachable"
    net.control_open = True
    exit_.offline = True
    assert frp.health(source, exit_, spec(), sleep=NOW).reason == "egress_direct_internet_failed"


def test_a_running_process_alone_is_not_health():
    net, source, exit_ = installed()
    exit_.active.clear()
    out = frp.health(source, exit_, spec(), sleep=NOW)
    assert (out.ok, out.reason) == (False, "egress_service_not_active") and out.checks["source_service_active"]
    assert frp.status(source, exit_, spec())["exit_service_active"] is False


def test_stop_start_and_restart_work_on_the_owned_installation_only():
    net, source, exit_ = installed()
    l = layout()
    assert frp.stop(source, exit_, spec()).ok and not source.active and not exit_.active
    assert frp.start(source, exit_, spec()).ok and l.unit in source.active and l.unit in exit_.active
    assert frp.restart(source, exit_, spec()).ok
    exit_.files[l.unit_path] += "# edited\n"
    refused = frp.start(source, exit_, spec())
    assert refused.reason == "egress_unit_ownership_unproven"
    frp.stop(source, exit_, spec())
    source.log.clear()
    assert frp.start(source, exit_, spec()).reason == "egress_unit_ownership_unproven"
    assert not any(c.startswith(": start") for c in source.log), "the source must not be started when the exit fails its preflight"


def test_remove_is_complete_idempotent_and_refuses_what_it_does_not_own():
    net, source, exit_ = installed()
    assert frp.remove(source, exit_, spec()).ok
    for host in (source, exit_):
        assert not host.files and not host.dirs and not host.active
    assert frp.remove(source, exit_, spec()).ok                                   # nothing left: nothing to do
    net2, s2, e2 = installed()
    e2.files[layout().directory + "/owner"] = "someone-else"
    out = frp.remove(s2, e2, spec())
    assert out.reason == "egress_ownership_unproven" and layout().directory + "/owner" in s2.files   # neither side was touched


def test_the_foreign_end_can_be_replaced_and_the_old_one_is_removed_only_after_the_new_one_proves_egress():
    net, source, exit_ = installed()
    new = net.add("new", "198.51.100.77")
    out = frp.move_exit(source, exit_, new, spec(), new_host="198.51.100.77", sleep=NOW)
    assert out.ok, out
    l = layout()
    assert l.unit in new.active and new.files[l.directory + "/server.crt"] == source.files[l.directory + "/server.crt"]
    assert not exit_.files and l.unit not in exit_.active                              # old end removed
    assert frp.health(source, new, spec(exit_host="198.51.100.77"), sleep=NOW).checks["observed_exit_ip"] == "198.51.100.77"


def test_a_failed_replacement_restores_the_old_end_and_cleans_the_new_one():
    net, source, exit_ = installed()
    new = net.add("new", "198.51.100.77")
    new.fail["enable"] = 1
    out = frp.move_exit(source, exit_, new, spec(), new_host="198.51.100.77", sleep=NOW)
    assert (out.ok, out.reason) == (False, "egress_service_failed") and out.rolled_back == ["exit"]
    assert not new.files and layout().unit in exit_.active                              # old end running again
    assert frp.health(source, exit_, spec(), sleep=NOW).ok


def test_replacement_with_the_old_end_unreachable_still_installs_the_new_one():
    net, source, exit_ = installed()
    exit_.down = True                                                                   # the old end does not answer at all
    new = net.add("new", "198.51.100.77")
    out = frp.move_exit(source, None, new, spec(), new_host="198.51.100.77", sleep=NOW)
    assert out.ok and layout().unit in new.active


def test_ports_avoid_those_already_claimed():
    control, proxy = frp.derived_ports(TID)
    other = "20d42c97ec404688a66a2d95582c729c"
    a = frp.allocate(other, {control, proxy})
    assert set(a).isdisjoint({control, proxy}) and a[0] != a[1]
    assert frp.allocate(other, set()) == frp.derived_ports(other)
