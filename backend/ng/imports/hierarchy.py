"""The IBSng ISP tree as AccountingPlus will hold it. Pure functions over the reader's public tables; nothing is written here.

Rules (the Owner's, applied to whatever the uploaded file actually contains - no name from any earlier file is built in except `Main`):

* The IBSng root named exactly `Main` (case-sensitive; `main` is a different node) is the Owner. It is not created as an ISP. Its direct
  child ISPs become top-level ISPs, and anything that sits directly under it (groups, customers) goes to ONE row marked `owner_root`.
* A customer belongs to the ISP in `users.isp_id`. Never the group's ISP, never an ancestor, never a default: a customer whose owner is
  missing or unknown is listed as unresolved and blocks the import.
* Every ISP is a real reseller and is kept, with zero customers too. The one exception is the technical node: the ISP that holds IBSng's
  built-in system administrator (admin_id 0) when it has no customers and no sub-ISPs. It is not shown; its groups go to the nearest visible
  ancestor and its logins are not imported. The source rows stay in the stored batch, and the Owner can show it on purpose (`keep`).
* IBSng groups are shared between ISPs, AccountingPlus groups belong to one ISP and a customer's group must be its ISP's own: each source group
  becomes one copy for every ISP whose customers use it (and one at the ISP that owns it), identical in every limit.
* A broken tree (a cycle, or a parent that does not exist) is reported, never guessed.
"""

ROOT_NAME = "Main"
OWNER = "__owner__"


def _s(value) -> str:
    return "" if value is None else str(value)


def analyze(public: dict, keep=frozenset()) -> dict:
    keep = {str(item) for item in keep}
    isps = {_s(row.get("isp_id")): row for row in public.get("isp") or []}
    groups = {_s(row.get("group_id")): row for row in public.get("groups") or []}
    customers_of = {}                                  # source ISP id -> source user ids that have a username (the customers)
    named_users = {}                                   # source user id -> username
    excluded, unresolved_owner, unresolved_group = [], [], []
    names = {_s(row.get("user_id")): _s(row.get("normal_username")) for row in public.get("normal_users") or [] if _s(row.get("normal_username"))}
    all_ids = []
    for user in public.get("users") or []:
        uid = _s(user.get("user_id"))
        all_ids.append(uid)
        if uid not in names:
            excluded.append(uid)                       # no username row at all: an incomplete account, it cannot be a login
            continue
        named_users[uid] = names[uid]
        owner = _s(user.get("isp_id")) if "isp_id" in user else ""
        if owner == "":
            unresolved_owner.append({"user_id": uid, "reason": "no_owner_value"})
        elif owner not in isps:
            unresolved_owner.append({"user_id": uid, "reason": "unknown_owner", "isp_id": owner})
        else:
            customers_of.setdefault(owner, []).append(uid)
        if _s(user.get("group_id")) not in groups:
            unresolved_group.append({"user_id": uid, "group_id": _s(user.get("group_id"))})
    groups_of = {}
    for gid, row in groups.items():
        groups_of.setdefault(_s(row.get("isp_id")), []).append(gid)
    admins_of = {}
    technical = set()
    for row in public.get("admin") or public.get("admins") or []:
        admins_of.setdefault(_s(row.get("admin_isp_id")), []).append(row)
        if _s(row.get("admin_id")) == "0" and _s(row.get("admin_isp_id")) in isps:
            technical.add(_s(row.get("admin_isp_id")))      # IBSng's built-in `system` administrator (id 0) lives in the technical node

    problems = {"cycles": [], "missing_parent": [], "duplicate_names": [], "root_case": [], "no_owner_root": False, "several_roots": []}
    parent = {}
    for ident, row in isps.items():
        raw = _s(row.get("isp_parent_id"))
        if raw in {"", "0"} and raw not in isps:
            parent[ident] = ""
        elif raw not in isps:
            parent[ident] = ""
            problems["missing_parent"].append({"source_id": ident, "name": _s(row.get("isp_name")), "parent": raw})
        else:
            parent[ident] = raw
    cyclic = set()
    for ident in isps:
        seen, cursor = set(), ident
        while cursor and cursor not in seen:
            seen.add(cursor)
            cursor = parent.get(cursor, "")
        if cursor:                                      # we came back to a node already on this walk
            cyclic.add(ident)
    for ident in sorted(cyclic):
        problems["cycles"].append({"source_id": ident, "name": _s(isps[ident].get("isp_name"))})
    # a node whose parent is missing is NOT treated as a root: it is an unresolved relationship
    missing = {item["source_id"] for item in problems["missing_parent"]}
    seen_names = {}
    for ident, row in isps.items():
        seen_names.setdefault(_s(row.get("isp_name")), []).append(ident)
    problems["duplicate_names"] = [{"name": name, "source_ids": ids} for name, ids in sorted(seen_names.items()) if len(ids) > 1]

    roots = [ident for ident in isps if parent[ident] == "" and ident not in missing and ident not in cyclic]
    exact = [ident for ident in roots if _s(isps[ident].get("isp_name")) == ROOT_NAME]
    owner_root = exact[0] if len(exact) == 1 else None
    if len(exact) > 1:
        problems["several_roots"] = [{"source_id": ident} for ident in exact]
    if owner_root is None and not exact:
        problems["no_owner_root"] = True
        problems["root_case"] = [{"source_id": ident, "name": _s(isps[ident].get("isp_name"))} for ident in roots
                                 if _s(isps[ident].get("isp_name")).lower() == ROOT_NAME.lower()]

    children = {}
    for ident, par in parent.items():
        if par:
            children.setdefault(par, []).append(ident)

    subtree = {}

    def total(ident, trail=()):
        if ident in subtree:
            return subtree[ident]
        if ident in trail:
            return 0
        value = len(customers_of.get(ident, [])) + sum(total(child, trail + (ident,)) for child in children.get(ident, []))
        subtree[ident] = value
        return value

    for ident in isps:
        total(ident)

    visible, reason = {}, {}

    def decide(ident, trail=()):
        if ident in visible:
            return visible[ident]
        if ident in trail:
            return False
        below = [decide(child, trail + (ident,)) for child in children.get(ident, [])]
        if ident == owner_root:
            visible[ident] = False                      # never an ISP: it is the Owner
            reason[ident] = "owner_root"
        elif ident in keep or any(below) or subtree.get(ident, 0) > 0 or ident not in technical:
            visible[ident] = True                       # every real reseller is kept, with or without customers
        else:
            visible[ident] = False
            reason[ident] = "technical_system_isp"
        return visible[ident]

    for ident in isps:
        decide(ident)
    # the Owner root counts as "shown" for the sake of its descendants, but it is never an ISP row itself
    holder_of = {}                                      # source ISP id -> where its groups and customers live: a visible ISP id, or OWNER

    def home(ident):
        cursor, guard = ident, set()
        while cursor and cursor not in guard:
            guard.add(cursor)
            if cursor == owner_root:
                return OWNER
            if visible.get(cursor):
                return cursor
            cursor = parent.get(cursor, "")
        return OWNER

    for ident in isps:
        holder_of[ident] = home(ident)

    def shown_parent(ident):
        cursor, guard = parent.get(ident, ""), set()
        while cursor and cursor not in guard:
            guard.add(cursor)
            if cursor == owner_root:
                return OWNER
            if visible.get(cursor):
                return cursor
            cursor = parent.get(cursor, "")
        return OWNER

    nodes = {}
    for ident, row in isps.items():
        nodes[ident] = {
            "source_id": ident, "name": _s(row.get("isp_name")), "source_parent_id": parent[ident] or None,
            "visible": bool(visible.get(ident)), "owner_root": ident == owner_root, "hidden_reason": reason.get(ident),
            "parent_source_id": (None if shown_parent(ident) == OWNER else shown_parent(ident)) if visible.get(ident) else None,
            "direct_customers": len(customers_of.get(ident, [])), "subtree_customers": subtree.get(ident, 0),
            "source_isp_id": ident,
            "groups": len(groups_of.get(ident, [])), "logins": [_s(a.get("admin_username") or a.get("username")) for a in admins_of.get(ident, [])],
            "login_ids": [_s(a.get("admin_id")) for a in admins_of.get(ident, [])],
            "locked": _s(row.get("isp_locked")).lower() in {"t", "true", "1"},
            "home": holder_of[ident],
        }
    # one AccountingPlus group per (source group, ISP that holds its customers) plus one at the ISP that owns it in the source
    copies = {}
    for gid, row in groups.items():
        owner_isp = _s(row.get("isp_id"))
        if owner_isp in isps:
            copies.setdefault((gid, holder_of[owner_isp]), {"group_id": gid, "home": holder_of[owner_isp], "customers": 0, "source_owner": True})
    for user in public.get("users") or []:
        uid, owner, gid = _s(user.get("user_id")), _s(user.get("isp_id")), _s(user.get("group_id"))
        if uid in named_users and owner in isps and gid in groups:
            entry = copies.setdefault((gid, holder_of[owner]), {"group_id": gid, "home": holder_of[owner], "customers": 0, "source_owner": False})
            entry["customers"] += 1
    # the Owner's own row holds what sits directly under the root AND every catalog group (one definition each, homed there), so any group needs it
    needs_owner_row = bool(copies) or any(holder_of.get(isp) == OWNER for isp in customers_of)
    return {
        "nodes": nodes, "owner_root": owner_root, "keep": sorted(keep & set(isps)), "customers_of": customers_of, "home": holder_of,
        "hidden": [node for node in nodes.values() if not node["visible"] and not node["owner_root"]],
        "problems": problems, "named_users": named_users, "all_user_ids": all_ids, "excluded_no_username": excluded,
        "unresolved_owner": unresolved_owner, "unresolved_group": unresolved_group,
        "unresolved_users": {"no_group": [r["user_id"] for r in unresolved_group], "no_isp": [r["user_id"] for r in unresolved_owner]},
        "group_copies": sorted(copies.values(), key=lambda c: (int(c["group_id"]) if c["group_id"].isdigit() else 0, c["group_id"], c["home"])),
        "needs_owner_row": needs_owner_row, "order": _order(nodes, parent),
    }


def _order(nodes, parent):
    """Parents first, so a child is created after the ISP it hangs from (hidden nodes are skipped by the caller)."""
    out, done, pending = [], {""}, list(nodes)
    for _ in range(len(nodes) + 1):
        ready = [ident for ident in pending if (parent.get(ident) or "") in done]
        if not ready:
            break
        out.extend(ready)
        done.update(ready)
        pending = [ident for ident in pending if ident not in ready]
    return out + pending
