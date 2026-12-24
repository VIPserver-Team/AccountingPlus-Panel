"""A Sanaei / 3x-ui panel with real state, for the bulk, migration, backup and recovery tests: inbounds with clients, the client endpoints the adapter uses, and switches to make it
misbehave (unreachable, refuse adds, rewrite a client's identity). It speaks the adapter's transport interface: `panel(method, path, form=None, json_body=None, headers=None, ...)`."""
import json
import re
import uuid


class StatefulPanel:
    def __init__(self, name="panel"):
        self.name, self.inbounds, self.calls, self.next_id = name, [], [], 1
        self.down = False
        self.refuse_add = set()              # emails the panel refuses to add
        self.rewrite_identity = set()        # emails whose uuid the panel changes on add (the identity guard must catch it)
        self.template = {"routing": {"rules": []}, "outbounds": []}

    # ---- seeding helpers
    def add_inbound(self, remark, protocol="vless", port=None, network="tcp"):
        row = {"id": self.next_id, "remark": remark, "enable": True, "listen": "", "port": port or 30000 + self.next_id, "protocol": protocol, "expiryTime": 0, "total": 0, "up": 0, "down": 0,
               "settings": json.dumps({"clients": []}), "streamSettings": json.dumps({"network": network, "security": "none"}), "sniffing": json.dumps({"enabled": True})}
        self.inbounds.append(row)
        self.next_id += 1
        return row

    def clients(self, row):
        return json.loads(row["settings"]).get("clients", [])

    def put_clients(self, row, clients):
        settings = json.loads(row["settings"])
        settings["clients"] = clients
        row["settings"] = json.dumps(settings)

    def seed_client(self, inbound, email, marker, uid=None, **extra):
        client = {"email": email, "id": uid or str(uuid.uuid5(uuid.NAMESPACE_DNS, email)), "enable": True, "expiryTime": 0, "totalGB": 0, "subId": "sub" + uuid.uuid5(uuid.NAMESPACE_DNS, "s" + email).hex[:12],
                  "limitIp": 0, "flow": "", "comment": marker, **extra}
        self.put_clients(inbound, self.clients(inbound) + [client])
        return client

    def find(self, email):
        for row in self.inbounds:
            for client in self.clients(row):
                if client["email"] == email:
                    return row, client
        return None, None

    def emails(self):
        return {c["email"] for row in self.inbounds for c in self.clients(row)}

    # ---- the transport
    def __call__(self, method, path, form=None, json_body=None, headers=None, query=None, root=False):
        self.calls.append((method, path))
        if self.down:
            return 500, {}, ""
        if path == "/":
            return 200, {}, '<meta name="csrf-token" content="tok">'
        if path == "/login":
            return 200, {"success": True}, ""
        if path == "/panel/api/inbounds/list":
            return 200, {"success": True, "obj": [dict(r) for r in self.inbounds]}, ""
        if path == "/panel/api/server/getNewVlessEnc":
            return 200, {"success": True, "obj": {"auths": [{"id": "x25519", "decryption": "mlkem768x25519plus.d", "encryption": "mlkem768x25519plus.e"}]}}, ""
        if path == "/panel/api/inbounds/add":
            row = dict(json_body, id=self.next_id)
            row.setdefault("up", 0), row.setdefault("down", 0)
            self.inbounds.append(row)
            self.next_id += 1
            return 200, {"success": True}, ""
        if path.startswith("/panel/api/inbounds/del/"):
            self.inbounds = [r for r in self.inbounds if str(r["id"]) != path.rsplit("/", 1)[-1]]
            return 200, {"success": True}, ""
        if path == "/panel/api/clients/add":
            client, ids = dict(json_body["client"]), json_body["inboundIds"]
            email = client["email"]
            if email in self.refuse_add:
                return 200, {"success": False, "msg": "email exists or panel refused"}, ""
            if self.find(email)[0] is not None:
                return 200, {"success": False, "msg": "Duplicate email: " + email}, ""
            if email in self.rewrite_identity:
                client["id"] = str(uuid.uuid4())
            row = next(r for r in self.inbounds if r["id"] in ids)
            self.put_clients(row, self.clients(row) + [client])
            return 200, {"success": True}, ""
        match = re.match(r"^/panel/api/clients/(get|del|update|traffic|links)/(.+)$", path)
        if match:
            verb, email = match.group(1), match.group(2).replace("%40", "@")
            row, client = self.find(email)
            if verb == "get":
                if client is None:
                    return 200, {"success": False, "msg": "not found"}, ""
                shown = dict(client, uuid=client.get("id"))
                return 200, {"success": True, "obj": {"client": shown, "inboundIds": [r["id"] for r in self.inbounds if email in {c["email"] for c in self.clients(r)}]}}, ""
            if client is None:
                return 200, {"success": False, "msg": "not found"}, ""
            if verb == "del":
                for r in self.inbounds:
                    self.put_clients(r, [c for c in self.clients(r) if c["email"] != email])
                return 200, {"success": True}, ""
            if verb == "update":
                client.update({k: v for k, v in (json_body or {}).items() if k not in ("uuid",)})
                self.put_clients(row, [client if c["email"] == email else c for c in self.clients(row)])
                return 200, {"success": True}, ""
            if verb == "traffic":
                return 200, {"success": True, "obj": {"up": 0, "down": 0, "lastOnline": 0}}, ""
            return 200, {"success": True, "obj": ["vless://link"]}, ""
        if re.match(r"^/panel/api/clients/.+/attach$", path):
            return 200, {"success": True}, ""
        if path == "/panel/api/xray/":
            return 200, {"success": True, "obj": {"xraySetting": self.template, "outboundTestUrl": ""}}, ""
        return 404, {"success": False}, ""
