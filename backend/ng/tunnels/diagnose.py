"""A read-only look at one tunnel on both servers: why does it carry (or not carry) real traffic?

Only fixed commands run: service state and restart counts, the last log lines, TCP details of the engine's connections, interface sizes
and counters, don't-fragment pings between the hosts, name resolution on the exit, and a few timed 3 MB downloads (through the tunnel by
hostname and by local lookup, and straight from the exit as the baseline). Nothing is written, stopped or restarted. Every output is
clipped, and the tunnel's token is replaced wherever it appears. Each takes `run(command, timeout, stdin=None) -> (status, output)`.
"""
import json
import shlex
import threading
import time

URL_HTTPS = "https://speed.cloudflare.com/__down?bytes=3000000"
URL_HTTP = "http://speed.cloudflare.com/__down?bytes=3000000"
TIMING = "%{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{size_download} %{speed_download}"
NO_PROXY = "env -u ALL_PROXY -u all_proxy -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy"
SETTLE = 5                                          # seconds into a download before the TCP state is sampled
PING_SIZES = (1200, 1372, 1452)                     # payload bytes; +28 for the headers: 1228, 1400, 1480
RESULT_LIMIT = 17000                                # a job result is stored as one bounded JSON text


def _curl(args: str, url: str) -> str:
    return f": diag-curl; {NO_PROXY} curl -sS --max-time 20 -o /dev/null -w '{TIMING}' {args} {shlex.quote(url)} 2>&1"


def _timing(text: str) -> dict:
    parts = (text or "").strip().split()
    names = ("lookup_s", "connect_s", "tls_s", "first_byte_s", "total_s", "bytes", "bytes_per_s")
    try:
        found = dict(zip(names, (float(x) for x in parts[-7:])))
        if len(found) < 7:
            raise ValueError("short")
    except ValueError:
        return {"error": (text or "no output").strip()[-160:]}
    return {name: (int(value) if name in {"bytes", "bytes_per_s"} else round(value, 3)) for name, value in found.items()}


def _unit_commands(units: list[str], journal_clip: int) -> dict:
    out = {}
    for unit in units:
        name = shlex.quote(unit)
        out[f"unit:{unit}"] = (f": diag-unit; systemctl show {name} -p ActiveState -p SubState -p NRestarts -p MainPID "
                              "-p ActiveEnterTimestamp -p MemoryCurrent 2>&1")
        out[f"journal:{unit}"] = f": diag-journal; journalctl -u {name} -n 25 --no-pager -o cat 2>&1 | tail -c {journal_clip}"
    return out


def _side_commands(units: list[str], control: int, other_host: str, journal_clip: int) -> dict:
    cmds = _unit_commands(units, journal_clip)
    cmds["tcp"] = f": diag-tcp; ss -tin state established '( sport = :{control} or dport = :{control} )' 2>&1 | head -24"
    cmds["snmp"] = (": diag-snmp; awk '/^Tcp:/{ if (!h) {split($0,k); h=1} else {split($0,v)} } END { for (i=2;i<=length(k);i++) "
                    "if (k[i]==\"RetransSegs\"||k[i]==\"OutSegs\"||k[i]==\"InSegs\"||k[i]==\"InErrs\") print k[i]\"=\"v[i] }' /proc/net/snmp 2>&1")
    cmds["links"] = ": diag-links; ip -o link show 2>&1 | awk '{print $2, $4, $5}' | head -12"
    for size in PING_SIZES:
        cmds[f"ping:{size}"] = f": diag-ping; ping -c 2 -W 2 -M do -s {size} {shlex.quote(other_host)} 2>&1 | tail -2"
    return cmds


# What the foreign-side SOCKS helper does for each connection, replayed once and timed: resolve, then connect to each address in order.
ORDER_SCRIPT = """import socket, time
t = time.time()
infos = socket.getaddrinfo('speed.cloudflare.com', 443, type=socket.SOCK_STREAM)
print('resolve', round(time.time() - t, 2))
for family, _, _, _, address in infos:
    t = time.time()
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect((address[0], 443))
        r = 'ok'
    except Exception as exc:
        r = type(exc).__name__
    finally:
        s.close()
    print(address[0], r, round(time.time() - t, 2))
"""
FAMILY_CURL = ": diag-family; curl -sS --max-time 8 -o /dev/null -w '%{time_connect} %{time_total} %{size_download}' -__N__ 'https://speed.cloudflare.com/__down?bytes=100000' 2>&1"


def _during(source, exit_, spec, token: str, tcp_command: str) -> dict:
    """Start one more download through the tunnel (by a lookup done here, so the exit's name handling is out of the picture), and look at
    both ends' TCP state and the interfaces' counters five seconds in, while it is moving or stalled."""
    holder = {}
    command = _curl(f"--noproxy '' --socks5 127.0.0.1:{spec.proxy}", URL_HTTPS)
    worker = threading.Thread(target=lambda: holder.setdefault("timing", _timing(source(command, 40)[1])), daemon=True)
    worker.start()
    time.sleep(SETTLE)
    sampled = {}
    for side, run in (("source", source), ("exit", exit_)):
        status, text = run(tcp_command, 40)
        status, links = run(": diag-linkstats; ip -s -o link show 2>&1 | awk '{print $2, $0}' | grep -E 'gre|acct' | cut -c1-230 | head -6", 30)
        sampled[side] = {"tcp": (text or "").replace(token, "[REDACTED]").strip()[-1400:] if token else (text or "").strip()[-1400:],
                         "link_counters": (links or "").strip()[-700:]}
    worker.join(40)
    sampled["download"] = holder.get("timing", {"error": "download did not report"})
    return sampled


def _run_all(run, commands: dict, clip: int, token: str) -> dict:
    results = {}
    for name, command in commands.items():
        status, text = run(command, 60)
        text = (text or "").replace(token, "[REDACTED]") if token else (text or "")
        results[name] = {"status": status, "text": text.strip()[-clip:]}
    return results


def _hints(source: dict, exit_: dict, downloads: dict) -> list[str]:
    hints = []
    for side, data in (("source", source), ("exit", exit_)):
        for name, item in data.items():
            if name.startswith("unit:") and "NRestarts=" in item["text"]:
                restarts = int(item["text"].split("NRestarts=")[1].split()[0] or 0)
                if restarts:
                    hints.append(f"{side}: {name[5:]} restarted {restarts} times")
            if name.startswith("ping:") and "100% packet loss" in item["text"]:
                hints.append(f"{side}: full-size packets of {name[5:]} bytes do not reach the other server (path MTU or fragments dropped)")
    direct = downloads.get("direct_from_exit_https", {})
    if direct.get("bytes", 0) < 2_900_000:
        hints.append("the exit's own download did not finish: the exit's internet or the test URL is the problem, not the tunnel")
    proxied = downloads.get("via_tunnel_name_https", {})
    local = downloads.get("via_tunnel_local_lookup_https", {})
    if proxied.get("bytes", 0) < 2_900_000:
        hints.append(f"through the tunnel only {proxied.get('bytes', 0)} of 3000000 bytes arrived" + (" (stalled)" if proxied.get("bytes", 0) else ""))
    if proxied.get("total_s", 0) > 4 and proxied.get("first_byte_s", 0) > 0.6 * proxied["total_s"]:
        hints.append("most of the time passed before the first byte: a slow connect phase on the exit side")
    if local.get("bytes", 0) >= 2_900_000 > proxied.get("bytes", 0):
        hints.append("a lookup done on this server works but a lookup done at the exit does not: name resolution or address order at the exit")
    if proxied.get("bytes_per_s") and direct.get("bytes_per_s") and proxied["bytes_per_s"] * 6 < direct["bytes_per_s"]:
        hints.append("the tunnel is more than six times slower than the exit's own connection: the transport is the limit")
    http, https = downloads.get("via_tunnel_name_http", {}), proxied
    if http.get("bytes", 0) >= 2_900_000 > https.get("bytes", 0):
        hints.append("plain HTTP through the tunnel works but HTTPS does not")
    return hints


def run(source, exit_, spec, units: dict, source_host: str, exit_host: str) -> dict:
    """Everything above for one tunnel; `units` is {'source': [...], 'exit': [...]}."""
    token = getattr(spec, "token", "")
    journal_clip = 700 if max(len(units["source"]), len(units["exit"])) > 2 else 1000
    src = _run_all(source, _side_commands(units["source"], spec.control, exit_host, journal_clip), 1300, token)
    exit_commands = _side_commands(units["exit"], spec.control, source_host, journal_clip)
    exit_commands["dns"] = ": diag-dns; getent ahosts speed.cloudflare.com 2>&1 | head -8"
    exit_commands["ipv6"] = ": diag-ipv6; ip -6 route get 2606:4700::6810:84e5 2>&1 | head -2"
    exit_commands["ipv4_only"] = FAMILY_CURL.replace("__N__", "4")
    exit_commands["ipv6_only"] = FAMILY_CURL.replace("__N__", "6")
    exit_commands["helper_order"] = ": diag-order; python3 - <<'PY'\n" + ORDER_SCRIPT + "PY"
    ext = _run_all(exit_, exit_commands, 1300, token)
    proxy = f"127.0.0.1:{spec.proxy}"
    downloads = {}
    for name, runner, command in (
            ("via_tunnel_name_https", source, _curl(f"--noproxy '' --socks5-hostname {proxy}", URL_HTTPS)),
            ("via_tunnel_name_http", source, _curl(f"--noproxy '' --socks5-hostname {proxy}", URL_HTTP)),
            ("via_tunnel_local_lookup_https", source, _curl(f"--noproxy '' --socks5 {proxy}", URL_HTTPS)),
            ("direct_from_exit_https", exit_, _curl("--noproxy '*'", URL_HTTPS))):
        status, text = runner(command, 40)
        downloads[name] = _timing(text)
    during = _during(source, exit_, spec, token, f": diag-during; ss -tin state established '( sport = :{spec.control} or dport = :{spec.control} )' 2>&1 | head -24")
    result = {"ports": {"control": spec.control, "proxy": spec.proxy}, "source": src, "exit": ext, "downloads": downloads, "during_transfer": during,
              "hints": _hints(src, ext, downloads), "writes_done": False}
    while len(json.dumps(result)) > RESULT_LIMIT:                       # keep the stored result valid JSON: shorten the longest text first
        longest = max(((side, name) for side in ("source", "exit") for name in result[side]), key=lambda k: len(result[k[0]][k[1]]["text"]))
        item = result[longest[0]][longest[1]]
        if len(item["text"]) < 120:
            break
        item["text"] = item["text"][-(len(item["text"]) // 2):]
    return result
