"""A fake Shahan panel API (apiV1) for the tests and the browser lab. A MOCK: it proves what AccountingPlus sends and does with the answers, nothing about a live panel.

It reproduces what was recorded on the installed panel: the token is read from the QUERY only (a missing one answers "Token is empty", a wrong one "Token is not valid", both HTTP 200 / response_code 200),
replies are padded with blank lines, a missing user answers `userinfo` with data null, `enable` is the string "true"/"false", ids are numeric strings, `userinfo` and `alluser` return the plaintext
password, writes acknowledge with the exact texts of the documentation (`suspenduser`/`unsuspenduser`/`changepassword` with data null). Switches model the unknowns the disposable-user test exists to settle:
`duplicate` (what a second adduser of an existing name does), `marker_stored` (does adduser keep `email`), `traffic_unit`, `edit_replaces` (does edituser blank what it is not sent),
`edit_ignores_password` (edituser acknowledges a new password but keeps the old one), and `php_fault` (a method whose handler crashes: HTTP 200, a PHP "Fatal error" printed as HTML, nothing
changed: this is what `changepassword` really does on the installed panel).
"""
import json
import secrets as rnd

from ng.ras.transport import TransportError

TOKEN = "tok_AbC123-xyz.789"
METRICS = {"memory": 41, "cpu": 7, "disk": 63}
PHP_FAULT = ("<br />\n<b>Fatal error</b>:  Uncaught ArgumentCountError: The number of elements in the type definition string must match the number of bind variables in "
             "/var/www/html/apiV1/api.php:632\nStack trace:\n#0 /var/www/html/apiV1/api.php(632): mysqli_stmt-&gt;bind_param()\n#1 {main}\n  thrown in <b>/var/www/html/apiV1/api.php</b> on line <b>632</b><br />\n")
ACK = {"adduser": ("User Created Success", True), "edituser": ("User Edited Success", True), "deleteuser": ("User deleted Success", True),
       "suspenduser": ("User Suspend Success", None), "unsuspenduser": ("User unsuspend Success", None), "changepassword": ("password changed", None)}


def reply(code=200, desc="", data=None, pad=True, tail=False):
    body = json.dumps({"data": data, "response_code": code, "response_desc": desc})
    if tail:
        body += json.dumps({"data": False, "response_code": 300, "response_desc": "Unknown method"})
    return ("\r\n\r\n\r\n" if pad else "") + body


class FakeShahanApi:
    def __init__(self, token=TOKEN, api_paths=("/apiV1/api.php",)):
        self.token, self.api_paths, self.calls, self.override, self.tail = token, set(api_paths), [], None, False
        self.users, self.next_id, self.online_users = {}, 1, []
        self.duplicate, self.marker_stored, self.traffic_unit, self.edit_replaces, self.edit_ignores_password = "reject", True, "mb", False, False
        self.php_fault = set()
        self.keeps_days = True                                          # False: a panel that accepts `days` but does not store it
        self.lose_answer, self.reject, self.bad_ack = {}, {}, {}        # method -> how many times: effect applied but the answer lost / a rejection / a wrong acknowledgement text

    # -- test helpers

    def seed(self, name, password="theirs", email="", enable="true", finishdate="2030-01-01", multiuser="1", traffic="", **extra):
        self.users[name] = {"id": str(self.next_id), "password": password, "email": email, "mobile": extra.get("mobile", ""), "multiuser": multiuser, "finishdate": finishdate,
                            "enable": enable, "traffic": traffic, "referral": extra.get("referral", ""), "telegramid": extra.get("telegramid", ""),
                            "days": extra.get("days", ""), "startdate": extra.get("startdate", "")}
        self.next_id += 1
        return self.users[name]["id"]

    def activate(self, name, today):
        """What the installed panel was seen to do (2026-11-29, one disposable account): the first time it sees the account online it sets `startdate` to that day and, when the account has
        `days` and the marker date 2100-01-01, `finishdate` to that day + `days`. An account with no `days` only gets a `startdate` (that is `ramin`)."""
        from datetime import timedelta
        user = self.users[name]
        if user["startdate"]:
            return
        user["startdate"] = today.isoformat()
        if user["days"] and user["finishdate"] == "2100-01-01":
            user["finishdate"] = (today + timedelta(days=int(user["days"]))).isoformat()

    def methods(self):
        return [call["method"] for call in self.calls]

    def writes(self):
        return [call for call in self.calls if call["method"] in ACK]

    # -- the wire

    def _row(self, name):
        user = self.users[name]
        return {"id": user["id"], "username": name, "password": user["password"], "email": user["email"], "mobile": user["mobile"], "multiuser": user["multiuser"],
                "startdate": user["startdate"], "finishdate": user["finishdate"], "enable": user["enable"], "traffic": user["traffic"], "referral": user["referral"], "info": "",
                "days": user["days"], "telegramid": user["telegramid"], "guid": rnd.token_hex(16), "sshnetmod": f"ssh://{name}:{user['password']}@panel.test:22#t",
                "sshnapsternetv": "npvt-ssh://abc", "shahanak": f"server=panel.test&username={name}&password={user['password']}", "shadowsockslink": "ss://x"}

    def __call__(self, method, path, form=None, json_body=None, headers=None, query=None, root=False):
        form = dict(form or {})
        name = form.get("method")
        self.calls.append({"method": name, "username": form.get("username"), "fields": sorted(key for key in form if key not in ("method", "password")), "path": path,
                           "token_in_query": "token" in (query or {}), "token_in_body": "token" in form})
        if self.override is not None:
            return self.override
        if path not in self.api_paths or method != "POST":
            return 404, {}, "<html>not found</html>"
        token = (query or {}).get("token")
        if not token:
            return 200, {}, reply(200, "Token is empty", data="Token is empty")
        if token != self.token:
            return 200, {}, reply(200, "Token is not valid", data="Token is not valid")
        if name == "serverinfo":
            return 200, {}, reply(200, "server info", [METRICS], tail=self.tail)
        if name == "userinfo":
            user = form.get("username", "")
            return 200, {}, reply(200, "user info retuned", self._row(user) if user in self.users else None)
        if name == "alluser":
            return 200, {}, reply(200, "all users", [self._row(user) for user in self.users], tail=self.tail)
        if name == "online":
            return 200, {}, reply(200, "online users", [{"username": user, "ip": "1.2.3.4", "pid": "1"} for user in self.online_users])
        if name in ACK:
            return self._write(name, form)
        return 200, {}, reply(300, "Unknown method", False)

    def _write(self, name, form):
        user = form.get("username", "")
        if name in self.php_fault:
            return 200, {}, PHP_FAULT
        if self.reject.get(name):
            self.reject[name] -= 1
            return 200, {}, reply(400, "Rejected by the panel", False)
        lost = self.lose_answer.get(name, 0) > 0
        if lost:
            self.lose_answer[name] -= 1
        desc, data = ACK[name]
        if self.bad_ack.get(name):
            self.bad_ack[name] -= 1
            desc = "Something else"
        if name == "adduser":
            if user in self.users:
                if self.duplicate == "reject":
                    return 200, {}, reply(200, "Username already exists", False)
                if self.duplicate == "overwrite":
                    self.users[user].update(password=form.get("password", ""), finishdate=form.get("finishdate", ""))
            else:
                traffic = form.get("traffic", "")
                if traffic and self.traffic_unit == "bytes":
                    traffic = str(int(traffic) * 1024 * 1024)
                self.seed(user, password=form["password"], email=form.get("email", "") if self.marker_stored else "", multiuser=form.get("multiuser", "1"),
                          finishdate=form.get("finishdate", ""), traffic=traffic, days=form.get("days", "") if self.keeps_days else "")
        elif user not in self.users:
            return 200, {}, reply(200, "User not found", False)
        elif name == "edituser":
            stored = self.users[user]
            if self.edit_replaces:
                stored.update(email="", mobile="", referral="", telegramid="", traffic="")
            for key in ("password", "email", "mobile", "multiuser", "finishdate", "referral", "telegramid", "traffic"):          # `days` is NOT editable: the installed panel ignores it in edituser (proved live)
                if key in form and not (key == "password" and self.edit_ignores_password):
                    stored[key] = form[key]
        elif name == "changepassword":
            self.users[user]["password"] = form["password"]
        elif name in ("suspenduser", "unsuspenduser"):
            self.users[user]["enable"] = "false" if name == "suspenduser" else "true"
        elif name == "deleteuser":
            del self.users[user]
        if lost:
            raise TransportError("provider_unreachable")
        return 200, {}, reply(200, desc, data, tail=self.tail)
