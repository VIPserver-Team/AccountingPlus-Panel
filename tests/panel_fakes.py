"""A 3x-ui panel fake that also speaks the unified clients API (add, get, update, attach, del) with inbound ids."""
import json

from tests.test_sanaei_routes import RoutePanel


class FullPanel(RoutePanel):
    def __init__(self):
        super().__init__()
        self.clients = {}                       # email -> {"client": {...}, "inboundIds": [...]}

    def _row(self, json_body, ident):
        port = json_body["port"]
        return dict(json_body, id=ident, tag=f"inbound-{port}", up=0, down=0)

    def __call__(self, method, path, form=None, json_body=None, headers=None, query=None, root=False):
        if self.down:
            return 500, {}, ""
        if path == "/panel/api/server/status":
            return 200, {"success": True, "obj": {"panelVersion": "3.9.0", "xray": {"state": "running", "version": "26.9.30"}}}, ""
        if path == "/panel/api/inbounds/add":
            ident = max([r["id"] for r in self.inbounds] + [0]) + 1
            row = self._row(json_body, ident)
            self.inbounds.append(row)
            self.events.append(("add", bool(row["enable"])))
            for client in json.loads(row["settings"]).get("clients", []):          # the dedicated-inbound path puts the client inside
                self.clients[client["email"]] = {"client": dict(client, comment=client.get("comment", "")), "inboundIds": [ident]}
            return 200, {"success": True}, ""
        if path.startswith("/panel/api/inbounds/update/"):
            row = next(r for r in self.inbounds if str(r["id"]) == path.rsplit("/", 1)[-1])
            if not getattr(self, "ignore_updates", False):                # a panel that answers success and keeps the old settings
                row.update({k: v for k, v in json_body.items() if k in ("remark", "port", "settings", "streamSettings", "sniffing", "enable")})
            self.events.append(("inbound_update", row["id"]))
            return 200, {"success": True}, ""
        if path.startswith("/panel/api/clients/get/"):
            record = self.clients.get(path.rsplit("/", 1)[-1])
            if record is None:
                return 200, {"success": False, "msg": "client not found"}, ""
            return 200, {"success": True, "obj": record}, ""
        if path == "/panel/api/clients/add":
            client = json_body["client"]
            self.clients[client["email"]] = {"client": dict(client, id="uuid-" + client["email"]), "inboundIds": list(json_body["inboundIds"])}
            self.events.append(("client_add", client["email"], tuple(json_body["inboundIds"])))
            return 200, {"success": True}, ""
        if path.startswith("/panel/api/clients/update/"):
            email = path.rsplit("/", 1)[-1]
            self.events.append(("client", bool(json_body["enable"])))
            if email in self.clients:
                self.clients[email]["client"] = dict(json_body)
            return 200, {"success": True}, ""
        if path.endswith("/attach"):
            email = path.split("/")[-2]
            self.clients[email]["inboundIds"] = sorted(set(self.clients[email]["inboundIds"]) | set(json_body["inboundIds"]))
            self.events.append(("attach", email))
            return 200, {"success": True}, ""
        if path.startswith("/panel/api/clients/del/"):
            email = path.rsplit("/", 1)[-1]
            self.clients.pop(email, None)
            self.events.append(("client_del", email))
            return 200, {"success": True}, ""
        if path.startswith("/panel/api/clients/traffic/"):
            return 200, {"success": True, "obj": {"up": 5, "down": 7, "lastOnline": 0}}, ""
        if path.startswith("/panel/api/inbounds/list"):
            rows = []
            for row in self.inbounds:
                emails = [e for e, rec in self.clients.items() if row["id"] in rec["inboundIds"]]
                settings = dict(json.loads(row["settings"]), clients=[{"email": e, "id": "SECRET-UUID"} for e in emails])
                rows.append(dict(row, settings=json.dumps(settings)))
            return 200, {"success": True, "obj": rows}, ""
        return super().__call__(method, path, form=form, json_body=json_body, headers=headers, query=query, root=root)


class ObjectSettingsPanel:
    """Wraps a panel fake the way 3x-ui 3.9 answers: an inbound's settings and streamSettings are listed as JSON objects, not strings,
    and a client's links come back as a list built from the loopback name the panel was reached by."""

    def __init__(self, inner):
        self.inner = inner

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def __call__(self, method, path, **kw):
        status, data, raw = self.inner(method, path, **kw)
        if path.startswith("/panel/api/clients/links/") and isinstance(data, dict) and data.get("success"):
            data = dict(data, obj=["vless://11111111-2222-3333-4444-555555555555@localhost:20000?type=tcp&security=none&encryption=none#acct-test"])
        if path.startswith("/panel/api/inbounds/list") and isinstance(data, dict) and isinstance(data.get("obj"), list):
            rows = []
            for row in data["obj"]:
                row = dict(row)
                for key in ("settings", "streamSettings"):
                    if isinstance(row.get(key), str):
                        row[key] = json.loads(row[key])
                rows.append(row)
            data = dict(data, obj=rows)
        return status, data, raw
