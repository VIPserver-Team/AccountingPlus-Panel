"""The API's access log never holds a secret link: the subscription and personal-link tokens are part of the path, and a log line outlives them in the journal and its backups."""
import copy
import logging
import re

from uvicorn.config import LOGGING_CONFIG

SECRET_PATH = re.compile(r"(/api/sub/|/sub/|/subscriptions/|/api/telegram/incoming/[^/?]+/)[^/?]+")


def redact(path: str) -> str:
    return SECRET_PATH.sub(r"\1***", path.split("?", 1)[0])


class Redact(logging.Filter):
    def filter(self, record):
        if isinstance(record.args, tuple) and len(record.args) >= 3 and isinstance(record.args[2], str):
            record.args = (*record.args[:2], redact(record.args[2]), *record.args[3:])
        return True


def log_config() -> dict:
    config = copy.deepcopy(LOGGING_CONFIG)
    config.setdefault("filters", {})["redact"] = {"()": "ng.api.accesslog.Redact"}
    config["handlers"]["access"]["filters"] = ["redact"]
    return config
