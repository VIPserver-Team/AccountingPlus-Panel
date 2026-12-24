"""Telegram Bot API client. One bounded HTTPS call per method, no silent retries.

`MockTransport` has the same interface and records every call, so the dispatcher has one code path for tests and
for production. Nothing in this module reads a token from disk: the caller passes it in.
"""

import json
import re
import urllib.error
import urllib.request
import uuid

BASE = "https://api.telegram.org"
TOKEN_PATTERN = re.compile(r"^\d{6,12}:[A-Za-z0-9_-]{30,60}$")


from ng.telegram.ui import entities


class TelegramApiError(Exception):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def valid_token(token: str) -> bool:
    return bool(TOKEN_PATTERN.fullmatch(token or ""))


def redact(text: str, token: str) -> str:
    """Remove the token from any text that is about to be stored or logged."""
    if not token:
        return text
    return text.replace(token, "<token>").replace(token.split(":", 1)[-1], "<token>")


SUCCESS = ("✅", "🛒", "➕")
DANGER = ("❌", "⛔", "🗑")
PRIMARY = ("🏢", "🔎", "📲", "👥 ساخت", "💳 شارژ", "🔄", "📦 فروش", "🎁")


def _style(text: str):
    """Telegram's own button colours: green for buying / creating / confirming, red for refusing / deleting / locking, blue only for the few main actions;
    everything else (lists, settings, back, home) stays neutral so the important buttons stand out. Shape and border are drawn by the Telegram app."""
    text = text.strip()
    if text.startswith(SUCCESS) or text in {"تأیید", "خرید", "تمدید", "فعال‌کردن"}:
        return "success"
    if text.startswith(DANGER) or text in {"لغو", "رد", "حذف", "غیرفعال‌کردن"}:
        return "danger"
    if text.startswith(PRIMARY) or text in {"تمدید کاربر"}:
        return "primary"
    return None


def styled(markup):
    if not isinstance(markup, dict):
        return markup
    out = dict(markup)
    for key in ("inline_keyboard", "keyboard"):
        if key in out:
            out[key] = [[_styled_button(button) for button in row] for row in out[key]]
    return out


def _styled_button(button):
    item = {"text": button} if isinstance(button, str) else dict(button)
    if "style" not in item and (style := _style(item.get("text", ""))):
        item["style"] = style
    return item


def _content(text, reply_markup):
    text, marks = entities(text[:4000])
    params = {"text": text}
    if marks:
        params["entities"] = marks
    if reply_markup is not None:
        params["reply_markup"] = styled(reply_markup)
    return params


class Transport:
    def __init__(self, token: str, timeout: int = 10, opener=None):
        if not valid_token(token):
            raise ValueError("invalid_token_format")
        self._token = token
        self._timeout = timeout
        self._open = opener or urllib.request.urlopen

    def call(self, method: str, **params):
        return self._post(method, json.dumps(params).encode(), "application/json")

    def send_file(self, method: str, field: str, chat_id, name: str, data: bytes, caption: str = ""):
        """sendPhoto / sendDocument: one multipart upload through the same opener (and so the same egress path) as every other call."""
        boundary = uuid.uuid4().hex
        fields = [("chat_id", str(chat_id))] + ([("caption", caption[:1000])] if caption else [])
        body = b"".join(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode() for key, value in fields)
        body += (f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; filename="{name}"\r\n'
                 f"Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
        return self._post(method, body, "multipart/form-data; boundary=" + boundary)

    def _post(self, method: str, body: bytes, content_type: str):
        request = urllib.request.Request(
            f"{BASE}/bot{self._token}/{method}", data=body,
            headers={"Content-Type": content_type}, method="POST")
        try:
            with self._open(request, timeout=self._timeout) as response:
                data = json.loads(response.read().decode())
        except urllib.error.HTTPError as exc:
            raise TelegramApiError(f"http_{exc.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise TelegramApiError("telegram_unreachable") from None
        except ValueError:
            raise TelegramApiError("telegram_bad_response") from None
        if not isinstance(data, dict) or not data.get("ok"):
            raise TelegramApiError(redact(str((data or {}).get("description", "telegram_call_failed")), self._token)[:120]
                                   if isinstance(data, dict) else "telegram_bad_response")
        if "result" not in data:
            raise TelegramApiError("telegram_bad_response")
        return data["result"]

    def get_me(self):
        return self.call("getMe")

    def get_webhook_info(self):
        return self.call("getWebhookInfo")

    def set_webhook(self, url, secret):
        return self.call("setWebhook", url=url, secret_token=secret, max_connections=1,
                         allowed_updates=["message", "callback_query"], drop_pending_updates=False)

    def delete_webhook(self):
        return self.call("deleteWebhook", drop_pending_updates=False)

    def get_updates(self, offset=None, timeout=0):
        params = {"timeout": timeout, "allowed_updates": ["message", "callback_query"]}
        if offset is not None:
            params["offset"] = offset
        return self.call("getUpdates", **params)

    def send_message(self, chat_id, text, reply_markup=None):
        return self.call("sendMessage", chat_id=chat_id, **_content(text, reply_markup))

    def edit_message(self, chat_id, message_id, text, reply_markup=None):
        """The same screen changes in place instead of a new message for every press."""
        try:
            return self.call("editMessageText", chat_id=chat_id, message_id=message_id, **_content(text, reply_markup))
        except TelegramApiError as exc:
            if "not modified" in str(exc):
                return None                                     # the same button twice: the screen already shows this
            raise

    def send_photo(self, chat_id, file_id, caption="", reply_markup=None):
        """A photo Telegram already holds (a receipt a customer sent), re-sent by its file_id: no upload."""
        params = {"chat_id": chat_id, "photo": file_id, "caption": caption[:1000]}
        if reply_markup is not None:
            params["reply_markup"] = styled(reply_markup)
        return self.call("sendPhoto", **params)

    def answer_callback(self, callback_query_id, text=None):
        params = {"callback_query_id": callback_query_id}
        if text:
            params["text"] = text[:190]
        return self.call("answerCallbackQuery", **params)


class MockTransport:
    def __init__(self, token: str = "123456789:" + "A" * 35, updates=None, fail=None):
        if not valid_token(token):
            raise ValueError("invalid_token_format")
        self.token = token
        self.sent = []
        self.answered = []
        self.updates = list(updates or [])
        self.fail = fail
        self.offsets = []
        self.webhook_url = ""

    def _maybe_fail(self, method):
        if self.fail and self.fail in (method, "*"):
            raise TelegramApiError("mock_configured_failure " + self.token)   # proves redaction in the caller

    def get_me(self):
        self._maybe_fail("getMe")
        return {"id": int(self.token.split(":", 1)[0]), "is_bot": True, "username": "synthetic_test_bot"}

    def get_webhook_info(self):
        self._maybe_fail("getWebhookInfo")
        return {"url": self.webhook_url}

    def set_webhook(self, url, secret):
        self._maybe_fail("setWebhook")
        self.webhook_url = url
        return True

    def delete_webhook(self):
        self._maybe_fail("deleteWebhook")
        self.webhook_url = ""
        return True

    def get_updates(self, offset=None, timeout=0):
        self._maybe_fail("getUpdates")
        self.offsets.append(offset)
        batch = [item for item in self.updates if offset is None or item["update_id"] >= offset]
        self.updates = []
        return batch

    def edit_message(self, chat_id, message_id, text, reply_markup=None):
        self._maybe_fail("editMessageText")
        self.sent.append({"chat_id": chat_id, "text": entities(text)[0], "reply_markup": reply_markup, "edited": message_id})
        return {"message_id": message_id}

    def send_message(self, chat_id, text, reply_markup=None):
        self._maybe_fail("sendMessage")
        self.sent.append({"chat_id": chat_id, "text": entities(text)[0], "reply_markup": reply_markup})
        return {"message_id": len(self.sent)}

    def send_file(self, method, field, chat_id, name, data, caption=""):
        self._maybe_fail(method)
        self.sent.append({"chat_id": chat_id, "method": method, "name": name, "data": data, "text": caption})
        return {"message_id": len(self.sent)}

    def send_photo(self, chat_id, file_id, caption="", reply_markup=None):
        self._maybe_fail("sendPhoto")
        self.sent.append({"chat_id": chat_id, "method": "sendPhoto", "photo": file_id, "text": caption, "reply_markup": reply_markup})
        return {"message_id": len(self.sent)}

    def answer_callback(self, callback_query_id, text=None):
        self._maybe_fail("answerCallbackQuery")
        self.answered.append({"id": callback_query_id, "text": text})
        return True
