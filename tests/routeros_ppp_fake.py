"""A RouterOS device for the MikroTik management tests: /ppp/active, /user, /user/group and /system/* with a small but real policy model, RouterOS 6 and 7 flavours,
`.proplist` and `?` queries honoured, and hooks to stage races. It runs behind tests/routeros_fake.FakeRouterOs (a real TLS server speaking the real wire format).

It proves our code against the behaviour the RouterOS documentation and field reports describe; it is NOT evidence about a real router."""

PRINT_NEEDS = "read"
REMOVE_NEEDS = "write"


class PppDevice:
    def __init__(self, version="6.49.23 (long-term)", user="acct-api", password="correct-horse", policies=("api", "read", "write"), group="mgmt", id_style="hex",
                 identity="MIK-Ho3in"):
        self.version, self.identity, self.user, self.group = version, identity, user, group
        self.policies = set(policies)
        self.users = {user: password} if "api" in self.policies else {}          # without the api policy a login is refused
        self.id_style = id_style                                                  # how session-id is written: hex (0x817001A9) or decimal
        self.ppp: list[dict] = []
        self.commands: list[list[str]] = []                                       # every sentence the server was sent, whole
        self.logins: list[tuple] = []
        self.legacy_login = False
        self.group_policy_readable = True
        self.remove_is_noop = False
        self.hook = None                                                           # called with (device, words) before each command is handled
        self.counter = 0x81700000
        self.item = 0x1A
        self.ipsec: list[dict] | None = []                                         # /ip/ipsec/active-peers; None = a router without IPsec (the command does not exist)

    def add_ipsec_peer(self, address, remote, ident="cust-a", state="established") -> dict:
        row = {".id": "*%X" % (0x30 + len(self.ipsec)), "id": ident, "dynamic-address": address, "remote-address": remote, "state": state}
        self.ipsec.append(row)
        return row

    def add_session(self, name, service, address="192.168.191.250", caller="198.51.100.178", session_id=None, **extra) -> dict:
        self.counter += 1
        self.item += 1
        number = int(session_id, 16) if isinstance(session_id, str) and not str(session_id).lower().startswith("0x") else (int(session_id, 16) if session_id else self.counter)
        shown = "0x%X" % number if self.id_style == "hex" else str(number)
        row = {".id": "*%X" % self.item, "name": name, "service": service, "caller-id": caller, "address": address, "uptime": "2m55s", "session-id": shown,
               "encoding": "MPPE128 stateless", "radius": "true", **extra}
        self.ppp.append(row)
        return row

    def _need(self, policy):
        if policy not in self.policies:
            raise KeyError("not enough permissions (9)")

    def handle(self, words):
        self.commands.append(list(words))
        if self.hook:
            self.hook(self, words)
        command, args = words[0], words[1:]
        attrs = {w[1:].partition("=")[0]: w[1:].partition("=")[2] for w in args if w.startswith("=")}
        queries = [(w[1:].partition("=")[0], w[1:].partition("=")[2]) for w in args if w.startswith("?")]
        wanted = [p for p in attrs.get(".proplist", "").split(",") if p]
        def shape(rows):
            out = []
            for row in rows:
                if all(str(row.get(k)) == v for k, v in queries):
                    out.append({k: row[k] for k in (wanted or row) if k in row})
            return out
        if command == "/system/resource/print":
            self._need(PRINT_NEEDS)
            return shape([{"version": self.version, "board-name": "RB5009", "architecture-name": "arm64"}])
        if command == "/system/identity/print":
            self._need(PRINT_NEEDS)
            return shape([{"name": self.identity}])
        if command == "/user/print":
            self._need(PRINT_NEEDS)
            return shape([{"name": self.user, "group": self.group}])
        if command == "/user/group/print":
            self._need(PRINT_NEEDS)
            if not self.group_policy_readable:
                raise KeyError("not enough permissions (9)")
            return shape([{"name": self.group, "policy": ",".join(sorted(self.policies))}])
        if command == "/ppp/active/print":
            self._need(PRINT_NEEDS)
            return shape(self.ppp)
        if command == "/ip/ipsec/active-peers/print":
            if self.ipsec is None:
                raise KeyError("no such command or directory (%s)" % command)
            self._need(PRINT_NEEDS)
            return shape(self.ipsec)
        if command == "/ppp/active/remove":
            self._need(REMOVE_NEEDS)
            target = next((row for row in self.ppp if row[".id"] == attrs.get(".id")), None)
            if target is None:
                raise KeyError("no such item (4)")
            if not self.remove_is_noop:
                self.ppp.remove(target)
            return []
        raise KeyError("no such command or directory (%s)" % command)

    # what the tests assert about
    def command_words(self) -> set:
        return {words[0] for words in self.commands}

    def removals(self) -> list[str]:
        return [words[1] for words in self.commands if words[0] == "/ppp/active/remove"]
