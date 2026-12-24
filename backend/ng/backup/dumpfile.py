"""Inspect a PostgreSQL custom-format archive WITHOUT restoring or executing any of it.

`pg_restore --list` reads the table of contents. From it we learn what produced the file, which tables it holds, and whether it
contains anything a plain data backup never has (functions, triggers, extensions, rules, other schemas). Such an archive is
refused before a database is even created. An IBSng archive is recognised and sent to the IBSng importer, never restored over
AccountingPlus.
"""

import re
from pathlib import Path

MAGIC = b"PGDMP"
# longest first, so "TABLE DATA" is not read as "TABLE"
KNOWN_TYPES = sorted([
    "SEQUENCE OWNED BY", "SEQUENCE SET", "TABLE DATA", "FK CONSTRAINT", "CHECK CONSTRAINT", "DEFAULT ACL", "MATERIALIZED VIEW DATA",
    "MATERIALIZED VIEW", "EVENT TRIGGER", "TEXT SEARCH CONFIGURATION", "TEXT SEARCH DICTIONARY", "TEXT SEARCH PARSER", "TEXT SEARCH TEMPLATE",
    "FOREIGN TABLE", "FOREIGN DATA WRAPPER", "FOREIGN SERVER", "USER MAPPING", "PUBLICATION TABLE", "PUBLICATION", "SUBSCRIPTION",
    "TABLE", "SEQUENCE", "INDEX", "CONSTRAINT", "DEFAULT", "SCHEMA", "COMMENT", "EXTENSION", "FUNCTION", "TRIGGER", "TYPE", "DOMAIN", "VIEW",
    "RULE", "POLICY", "AGGREGATE", "OPERATOR", "OPERATOR CLASS", "OPERATOR FAMILY", "COLLATION", "CAST", "PROCEDURE", "LANGUAGE", "ACL",
    "STATISTICS", "CONVERSION", "SHELL TYPE", "ROW SECURITY", "LARGE OBJECT", "BLOB", "BLOBS", "PROCEDURAL LANGUAGE", "TRANSFORM",
], key=len, reverse=True)
NATIVE_ALLOWED = frozenset({"TABLE", "TABLE DATA", "SEQUENCE", "SEQUENCE OWNED BY", "SEQUENCE SET", "INDEX", "CONSTRAINT", "FK CONSTRAINT",
                            "CHECK CONSTRAINT", "DEFAULT", "SCHEMA", "COMMENT"})
IBSNG_TABLES = frozenset({"isp", "users", "normal_users", "ras"})
APLUS_TABLES = frozenset({"schema_meta", "customers", "resellers", "admins"})
# the tables the IBSng reader selects from; nothing else is ever restored from an IBSng archive
IBSNG_NEEDED = frozenset({"isp", "groups", "group_attrs", "charge_rules", "charge_rule_attrs", "users", "normal_users", "user_attrs", "ras",
                          "connection_log", "admin", "admin_perms", "user_audit_log", "voip_users"})
IBSNG_RESTORED_TYPES = frozenset({"TABLE", "TABLE DATA", "SEQUENCE", "SEQUENCE SET", "SEQUENCE OWNED BY", "TYPE", "DOMAIN", "SHELL TYPE"})

_ENTRY = re.compile(r"^(\d+); (\d+) (\d+) (.+)$")


def parse_toc(text: str) -> dict:
    header, entries = {}, []
    for line in text.splitlines():
        if line.startswith(";"):
            key, _, value = line[1:].partition(":")
            if value:
                header[key.strip().lower()] = value.strip()
            continue
        match = _ENTRY.match(line)
        if not match:
            continue
        rest = match.group(4)
        kind = next((k for k in KNOWN_TYPES if rest == k or rest.startswith(k + " ")), None)
        if kind is None:
            entries.append({"line": line, "type": "UNKNOWN:" + rest.split(" ", 1)[0], "schema": "", "name": "", "table": ""})
            continue
        fields = rest[len(kind):].strip().split()
        schema = fields[0] if fields else ""
        name = fields[1] if len(fields) > 1 else ""
        entries.append({"line": line, "type": kind, "schema": schema, "name": name,
                        "table": name if kind in {"TABLE", "TABLE DATA", "CONSTRAINT", "FK CONSTRAINT", "CHECK CONSTRAINT", "DEFAULT"} else ""})
    return {"header": header, "entries": entries}


def read_header(path) -> dict:
    with open(path, "rb") as handle:
        head = handle.read(4096)
    if head.startswith(MAGIC):
        if len(head) < 11 or head[10] != 1:
            raise ValueError("dump_format_unsupported")             # tar and directory archives are not accepted
        return {"format": "pg_custom", "archive_version": f"{head[5]}.{head[6]}.{head[7]}"}
    sample = head[:2048].decode("utf-8", "ignore")
    if sample.lstrip().startswith(("--", "SET ", "COPY ", "CREATE ", "BEGIN", "\\connect")) or "PostgreSQL database dump" in sample:
        raise ValueError("dump_plain_sql_not_accepted")
    raise ValueError("dump_format_unknown")


def inspect(path, lister) -> dict:
    """What the file is. `lister(path) -> str` is `pg_restore --list` (replaceable in tests)."""
    header = read_header(path)
    toc = parse_toc(lister(str(path)))
    tables = sorted({e["name"] for e in toc["entries"] if e["type"] == "TABLE" and e["schema"] in {"public", "-"}})
    kinds = sorted({e["type"] for e in toc["entries"]})
    other_schemas = sorted({e["schema"] for e in toc["entries"] if e["type"] in {"TABLE", "TABLE DATA"} and e["schema"] not in {"public", "-", ""}})
    if APLUS_TABLES <= set(tables):
        origin = "accountingplus"
    elif IBSNG_TABLES <= set(tables):
        origin = "ibsng"
    else:
        origin = "unknown"
    forbidden = sorted({e["type"] for e in toc["entries"] if e["type"] not in NATIVE_ALLOWED})
    h = toc["header"]
    return {**header, "origin": origin, "database": h.get("dbname", ""), "server_version": h.get("dumped from database version", ""),
            "pg_dump_version": h.get("dumped by pg_dump version", ""), "archive_created": h.get("archive created at", ""),
            "entries": len(toc["entries"]), "tables": tables, "entry_types": kinds, "forbidden_types": forbidden, "other_schemas": other_schemas,
            "size_bytes": Path(path).stat().st_size, "_toc": toc}


def native_problems(info: dict) -> list[str]:
    """Reasons an archive may not be restored as an AccountingPlus backup."""
    problems = []
    if info["origin"] == "ibsng":
        problems.append("dump_is_ibsng_use_the_importer")
    elif info["origin"] != "accountingplus":
        problems.append("dump_not_accountingplus")
    if info["forbidden_types"]:
        problems.append("dump_contains_executable_objects")
    if info["other_schemas"]:
        problems.append("dump_other_schemas")
    return problems


def ibsng_list_text(info: dict) -> str:
    """A `pg_restore -L` list that restores only the tables the IBSng reader selects from (and the types their columns need)."""
    keep = []
    for entry in info["_toc"]["entries"]:
        kind = entry["type"]
        if kind not in IBSNG_RESTORED_TYPES:
            continue
        if kind in {"TABLE", "TABLE DATA"} and entry["name"] not in IBSNG_NEEDED:
            continue
        keep.append(entry["line"])
    return "\n".join(keep) + "\n"


def ibsng_missing(info: dict) -> list[str]:
    return sorted(IBSNG_NEEDED - set(info["tables"]) - {"voip_users"})
