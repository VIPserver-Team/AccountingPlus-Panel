"""Read an authorized IBSng backup. Passwords and RADIUS secrets leave this parser separately.

Supported inputs are an `ibsng-json` document and a PostgreSQL plain-text dump
that uses COPY blocks. The tables are the revision 150 names inspected on the
read-only IBSng source. This parser does not connect to IBSng.
"""

import json

COPY_TABLES = {
    "isp", "groups", "group_attrs", "users", "normal_users", "user_attrs",
    "admin", "admins", "admin_perms", "ras", "connection_log", "connection_log_details",
    "user_audit_log", "voip_users",
}
SECRET_COLUMNS = {"radius_secret", "normal_password", "admin_password", "password", "voip_password"}


class SourceError(ValueError):
    pass


def parse_source(raw: str) -> tuple[dict, dict, str, str]:
    if len(raw) > 8_000_000:
        raise SourceError("import_too_large")
    text = raw.lstrip()
    if text.startswith("{"):
        return _json(text)
    if "COPY " in text:
        return _copy(text)
    raise SourceError("import_format")


def classify_password(value: str | None) -> str:
    """Revision 150 encodings. A class is not proof that AccountingPlus can authenticate it."""
    if value is None or value == "":
        return "missing"
    if value.startswith("$1$"):
        return "md5crypt"
    if value.startswith("$$$"):
        return "sha512"
    if value.startswith("1$1"):
        return "bcrypt"
    if len(value) == 32 and all(character in "0123456789abcdefABCDEF" for character in value):
        return "ntlm"
    if any(character.isspace() for character in value):
        return "unsupported"
    if len(value) > 128:
        return "unsupported"
    return "plaintext"


def _json(text: str) -> tuple[dict, dict, str, str]:
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SourceError("import_format") from exc
    if document.get("format") != "ibsng-json":
        raise SourceError("import_format")
    tables = document.get("tables")
    if not isinstance(tables, dict):
        raise SourceError("import_structure")
    public, secrets = _split(tables)
    return public, secrets, "ibsng-json", str(document.get("revision") or "")


def _copy(text: str) -> tuple[dict, dict, str, str]:
    tables: dict[str, list] = {}
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        if line.startswith("COPY "):
            name = line.split()[1].split(".")[-1]
            if name not in COPY_TABLES or "(" not in line:
                index += 1
                continue
            columns = [part.strip() for part in line[line.index("(") + 1:line.index(")")].split(",")]
            index += 1
            rows = []
            while index < len(lines) and lines[index] != "\\.":
                values = lines[index].split("\t")
                row = {}
                for column, value in zip(columns, values):
                    row[column] = None if value == "\\N" else value
                rows.append(row)
                index += 1
            tables[name] = rows
        index += 1
    if "admin" not in tables and "admins" in tables:
        tables["admin"] = tables["admins"]
    public, secrets = _split(tables)
    return public, secrets, "ibsng-copy", ""


def _split(tables: dict) -> tuple[dict, dict]:
    public = {}
    secrets = {"users": {}, "admins": {}}
    for name, rows in tables.items():
        if not isinstance(rows, list):
            raise SourceError("import_structure")
        cleaned = []
        for row in rows:
            if not isinstance(row, dict):
                raise SourceError("import_structure")
            item = dict(row)
            if name == "normal_users":
                kind = classify_password(item.get("normal_password"))
                if kind in {"plaintext", "ntlm"}:
                    secrets["users"][str(item.get("user_id"))] = {"kind": kind, "value": item.get("normal_password")}
                item["password_class"] = kind
                item.pop("normal_password", None)
            elif name in {"admin", "admins"}:
                kind = classify_password(item.get("admin_password") or item.get("password"))
                item["password_class"] = kind
                item.pop("admin_password", None)
                item.pop("password", None)
            elif name == "ras":
                item["secret_present"] = bool(item.get("radius_secret"))
                item.pop("radius_secret", None)
            else:
                for column in SECRET_COLUMNS:
                    item.pop(column, None)
            cleaned.append(item)
        public[name] = cleaned
    if "users" not in public and "normal_users" not in public:
        raise SourceError("import_structure")
    return public, secrets
