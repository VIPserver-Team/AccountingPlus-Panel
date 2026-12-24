"""The bulk password generator: every mode, the exact length and character set, distinct passwords whenever the space allows it, secure randomness only, a refused impossible
batch (nothing created, nothing charged), one-time delivery, secrecy in logs / history / exports, and a retry that rotates nothing. Synthetic customers only."""
import io
import logging
import re
import string

import pytest
from sqlalchemy import func, select

from ng.domain import password_generator as pg
from ng.domain.credentials import read_password
from ng.models import AuditEvent, Customer, CustomerCredential, WalletLedger
from ng.security.passwords import verify_password
from tests.test_batch_history import create, shop  # noqa: F401  (the fixture)

LOWER, UPPER, DIGITS = set(string.ascii_lowercase), set(string.ascii_uppercase), set(string.digits)


def policy(mode, length, **extra):
    return {"mode": mode, "length": length, **extra}


# ------------------------------------------------------------------------------------------------------------- the policy


def test_the_policy_is_validated_and_a_length_is_never_rounded_or_cut():
    for bad in (None, "numeric", {}, {"mode": "emoji", "length": 4}, {"mode": "numeric"}, {"mode": "numeric", "length": 0}, {"mode": "numeric", "length": 129},
                {"mode": "numeric", "length": 4.5}, {"mode": "numeric", "length": True}, {"mode": "numeric", "length": "4"}, {"mode": "letters", "length": 4, "case": "mixed"},
                {"mode": "mixed", "length": 8, "symbols": "yes"}):
        with pytest.raises(pg.PasswordPolicyError):
            pg.parse(bad)
    for length in (1, 2, 3, 4, 8, 64, 128):                                                        # ONE character is allowed on purpose (the permissive policy), 128 is the bound
        assert all(len(p) == length for p in pg.generate(policy("alnum", length), 5))
    assert pg.parse({"mode": "same"})["mode"] == "same"
    with pytest.raises(pg.PasswordPolicyError):
        pg.generate({"mode": "same"}, 3)                                                           # the shared password is typed, never generated


@pytest.mark.parametrize("length", [1, 3, 4, 6, 12])
def test_numeric_passwords_are_exactly_that_many_digits(length):
    wanted = min(50, 10 ** length)                                                                  # a 1-digit PIN has only ten possibilities: ask for what the space holds
    out = pg.generate(policy("numeric", length), wanted)
    assert len(out) == len(set(out)) == wanted and all(len(p) == length and set(p) <= DIGITS for p in out)
    assert any(p.startswith("0") for p in pg.generate(policy("numeric", 3), 400))                   # leading zeros are kept: a 3-digit PIN is 3 characters, never 2


def test_letters_only_in_each_case():
    for case, allowed in (("upper", UPPER), ("lower", LOWER), ("both", UPPER | LOWER)):
        out = pg.generate(policy("letters", 10, case=case), 40)
        assert all(len(p) == 10 and set(p) <= allowed for p in out), case
    assert any(set(p) & UPPER and set(p) & LOWER for p in pg.generate(policy("letters", 10), 40))


def test_letters_and_numbers_always_hold_both_kinds():
    out = pg.generate(policy("alnum", 8), 300)
    assert all(len(p) == 8 and set(p) <= (UPPER | LOWER | DIGITS) and set(p) & DIGITS and set(p) & (UPPER | LOWER) for p in out)
    upper = pg.generate(policy("alnum", 6, case="upper"), 100)
    assert all(set(p) <= (UPPER | DIGITS) and set(p) & DIGITS and set(p) & UPPER for p in upper)


def test_mixed_passwords_hold_every_class_and_symbols_only_when_asked():
    plain = pg.generate(policy("mixed", 10), 300)
    assert all(len(p) == 10 and set(p) <= (UPPER | LOWER | DIGITS) and set(p) & UPPER and set(p) & LOWER and set(p) & DIGITS for p in plain)
    symbols = pg.generate(policy("mixed", 12, symbols=True), 300)
    assert all(len(p) == 12 and set(p) & set(pg.SYMBOLS) and set(p) & UPPER and set(p) & LOWER and set(p) & DIGITS and set(p) <= (UPPER | LOWER | DIGITS | set(pg.SYMBOLS)) for p in symbols)
    assert not any(c in pg.SYMBOLS for p in plain for c in p)                                       # no symbol unless the box was ticked
    assert all(len(p) == 2 for p in pg.generate(policy("mixed", 2), 20))                            # shorter than the number of classes: just that many characters, nothing padded


def test_the_symbols_are_safe_to_type_and_to_put_in_a_form():
    assert not set(pg.SYMBOLS) & set("'\"\\ <>;`,")                                                     # no quote, backslash, space, angle bracket, comma (a comma would break the CSV)


# ------------------------------------------------------------------------------------------------------------- distinct, and honest about small spaces


def test_the_space_is_counted_exactly():
    brute = lambda groups, n: sum(1 for t in __import__("itertools").product("".join(groups), repeat=n) if all(set(t) & set(g) for g in groups))
    assert pg.space_size(pg.parse(policy("numeric", 3))) == 1000 and pg.space_size(pg.parse(policy("letters", 2, case="upper"))) == 676
    assert pg.space_size(pg.parse(policy("alnum", 2))) == brute([string.ascii_letters, string.digits], 2) == 1040
    assert pg.space_size(pg.parse(policy("mixed", 3))) == brute([string.ascii_uppercase, string.ascii_lowercase, string.digits], 3)
    assert pg.space_size(pg.parse(policy("mixed", 2))) == 62 ** 2                                           # shorter than the classes: no class rule


def test_every_password_of_a_batch_is_different_even_when_the_batch_fills_the_whole_space():
    full = pg.generate(policy("numeric", 3), 1000)
    assert sorted(full) == [str(n).zfill(3) for n in range(1000)]                                            # all 1000, each once, in a random order
    assert full != sorted(full)
    assert len(set(pg.generate(policy("alnum", 2), 1040))) == 1040                                           # the constrained space too
    assert len(set(pg.generate(policy("mixed", 8, symbols=True), 5000))) == 5000


def test_an_impossible_batch_is_refused_unless_repeats_are_explicitly_allowed():
    with pytest.raises(pg.PasswordPolicyError, match="password_space_too_small"):
        pg.generate(policy("numeric", 3), 1001)
    repeated = pg.generate(policy("numeric", 3, allow_repeats=True), 1500)
    assert len(repeated) == 1500 and len(set(repeated)) == 1000 and all(len(p) == 3 for p in repeated)       # every password exists once before any is repeated
    info = pg.describe(policy("numeric", 3), 1500)
    assert info["problem"] == "password_space_too_small" and info["space"] == "1000" and info["distinct"] is False
    assert pg.describe(policy("numeric", 3, allow_repeats=True), 1500)["problem"] == "password_repeats_allowed"
    assert pg.describe(policy("numeric", 4), 100)["problem"] is None


def test_the_description_is_a_format_never_a_password():
    info = pg.describe(policy("numeric", 4), 100)
    assert info["mode"] == "numeric" and info["length"] == 4 and info["count"] == 100 and info["space"] == "10000" and info["warning"] is None
    assert set(info) >= {"alphabet", "classes", "distinct"} and not any(isinstance(v, str) and re.fullmatch(r"\d{4}", v) and k != "space" for k, v in info.items())
    assert pg.describe({"mode": "same"}, 50)["warning"] == "same_password"
    assert pg.describe(policy("mixed", 128, symbols=True), 5000)["space_huge"] is True


# ------------------------------------------------------------------------------------------------------------- secure randomness only


def test_only_the_operating_systems_secure_generator_is_used(monkeypatch):
    import ast
    import random
    tree = ast.parse(open(pg.__file__).read())
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert imported == {"secrets", "string"}                                                                  # no `random`, no `time`, no counter: only the operating system's generator
    def banned(*_a, **_k):
        raise AssertionError("the predictable module-level generator was used")
    for name in ("random", "choice", "randrange", "randint", "shuffle", "sample", "choices", "seed"):
        monkeypatch.setattr(random, name, banned)                                                             # the shared Mersenne Twister must never be touched
    out = pg.generate(policy("mixed", 10, symbols=True), 200) + pg.generate(policy("numeric", 6), 200) + pg.generate(policy("letters", 8), 50)
    assert len(out) == 450


def test_nothing_in_the_form_or_the_backend_uses_a_predictable_source_for_passwords():
    from pathlib import Path
    customers = (Path(__file__).parent.parent / "frontend/src/views/Customers.vue").read_text()
    bulk = customers[customers.index("// ---- bulk creation"):customers.index("function printSheet()")]
    assert "Math.random" not in bulk and "password_policy" in bulk                                            # the browser asks, the server generates
    assert "Math.random" not in customers[customers.index("function generate()"):customers.index("const quote = ref(null)")]
    out = pg.generate(policy("numeric", 6), 300)
    assert out != sorted(out) and out != sorted(out, reverse=True)
    steps = {int(b) - int(a) for a, b in zip(out, out[1:])}
    assert len(steps) > 250                                                                                   # no sequence, no constant step


# ------------------------------------------------------------------------------------------------------------- the batch itself (preview, create, delivery, secrecy)


def make(shop, expression, key, **body):
    app, owner, isp, other, group, http, auth = shop
    return http.post("/api/customers/batch", headers=auth | {"Idempotency-Key": key},
                     json={"expression": expression, "reseller_id": isp.id, "group_id": group.id, "deliver_credentials": True, **body})


def preview(shop, expression, **body):
    app, owner, isp, other, group, http, auth = shop
    return http.post("/api/customers/batch/preview", headers=auth, json={"expression": expression, "reseller_id": isp.id, "group_id": group.id, **body})


def stored(shop, username):
    app = shop[0]
    with app.state.sessions() as db:
        row = db.scalar(select(Customer).where(Customer.username == username))
        return read_password(app.state.directory.secrets, db.get(CustomerCredential, row.id)), row.password_hash


def test_preview_names_the_format_the_exact_count_and_the_space_and_create_matches_it(shop):
    seen = preview(shop, "ram{001-100}", password_policy=policy("numeric", 4)).json()
    assert (seen["count"], seen["will_write"], seen["charge_total"]) == (100, 100, 1000)
    assert seen["password"]["mode"] == "numeric" and seen["password"]["length"] == 4 and seen["password"]["space"] == "10000" and seen["password"]["problem"] is None
    made = make(shop, "ram{001-100}", "gen-key-000001", password_policy=policy("numeric", 4))
    assert made.status_code == 200, made.text
    items = made.json()["items"]
    assert made.json()["written"] == seen["will_write"] == len(items) == 100                               # the preview's count is the batch's size
    passwords = [i["password"] for i in items]
    assert len(set(passwords)) == 100 and all(re.fullmatch(r"\d{4}", p) for p in passwords)               # each customer its own 4-digit PIN
    assert all(i["status"] == "created" and i["isp_name"] and i["group_name"] and i["username"].startswith("ram") for i in items)


def test_letters_and_numbers_for_fifty_customers_are_all_different_eight_character_passwords(shop):
    shop[0].state.wallet.admin_credit(shop[1], shop[2].id, 100000, "lab", "gen-funds-0001")
    made = make(shop, "user{01-50}", "gen-key-000002", password_policy=policy("alnum", 8))
    passwords = [i["password"] for i in made.json()["items"]]
    assert len(passwords) == len(set(passwords)) == 50 and all(len(p) == 8 and set(p) <= (UPPER | LOWER | DIGITS) for p in passwords)


def test_the_generated_passwords_are_what_the_customers_really_have(shop):
    made = make(shop, "real{1-5}", "gen-key-000003", password_policy=policy("mixed", 10, symbols=True))
    for item in made.json()["items"]:
        secret, digest = stored(shop, item["username"])
        assert secret == item["password"] and verify_password(digest, item["password"])                     # sealed storage and the login hash agree with what was handed over


def test_the_same_password_for_everyone_is_used_exactly_as_typed_and_flagged_in_the_preview(shop):
    assert preview(shop, "same{1-4}", password_policy={"mode": "same"}).json()["password"]["warning"] == "same_password"
    made = make(shop, "same{1-4}", "gen-key-000004", password="1")
    assert made.status_code == 200 and {i["password"] for i in made.json()["items"]} == {"1"}                  # one character, as the Owner chose: the permissive policy is kept
    again = make(shop, "same{5-6}", "gen-key-000005", password="  spaced pw  ")
    assert {i["password"] for i in again.json()["items"]} == {"  spaced pw  "}                                 # not trimmed, not replaced


def test_an_impossible_batch_creates_and_charges_nothing_and_says_why(shop):
    app = shop[0]
    seen = preview(shop, "tiny{001-150}", password_policy=policy("numeric", 2)).json()
    assert seen["password"]["problem"] == "password_space_too_small" and seen["password"]["space"] == "100" and seen["ready"] is False
    refused = make(shop, "tiny{001-150}", "gen-key-000006", password_policy=policy("numeric", 2))
    assert refused.status_code == 400 and refused.json()["detail"] == "password_space_too_small"
    with app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(Customer).where(Customer.username.like("tiny%"))) == 0
        assert db.scalar(select(func.count()).select_from(WalletLedger).where(WalletLedger.kind == "charge")) == 0
    receipt = shop[5].get("/api/customers/batches?status=failed", headers=shop[6]).json()
    assert "password_space_too_small" in {r["last_error"] for r in receipt["items"]}
    allowed = make(shop, "tiny{001-150}", "gen-key-000007", password_policy=policy("numeric", 2, allow_repeats=True))
    assert allowed.status_code == 200 and len({i["password"] for i in allowed.json()["items"]}) == 100          # explicit consent: repeats, every distinct one used first


def test_a_bad_policy_is_refused_before_anything_happens(shop):
    for bad in ({"mode": "numeric", "length": 0}, {"mode": "numeric", "length": 200}, {"mode": "glitter", "length": 4}, {"mode": "letters", "length": 5, "case": "x"}):
        assert preview(shop, "bad{1-3}", password_policy=bad).status_code == 400
        assert make(shop, "bad{1-3}", "gen-key-bad-" + str(bad["length"]) + bad["mode"], password_policy=bad).status_code == 400
    with shop[0].state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(Customer).where(Customer.username.like("bad%"))) == 0


def test_a_retry_rotates_no_password_and_charges_once(shop):
    first = make(shop, "keep{1-5}", "gen-key-000008", password_policy=policy("mixed", 10))
    mine = {i["username"]: i["password"] for i in first.json()["items"]}
    before = {u: stored(shop, u) for u in mine}
    again = make(shop, "keep{1-5}", "gen-key-000008", password_policy=policy("mixed", 10))
    assert again.json()["replayed"] is True and again.json()["items"] == []                                  # nothing regenerated, nothing handed out twice
    assert {u: stored(shop, u) for u in mine} == before and {u: before[u][0] for u in mine} == mine
    with shop[0].state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(WalletLedger).where(WalletLedger.kind == "charge")) == 1
    changed = make(shop, "keep{1-5}", "gen-key-000008", password_policy=policy("numeric", 4))
    assert changed.status_code == 400 and changed.json()["detail"] == "idempotency_conflict"                 # a different policy under the same key is not silently accepted


def test_retrying_a_partial_batch_leaves_existing_customers_untouched_and_gives_only_new_ones_a_password(shop):
    make(shop, "part{1-3}", "gen-key-000009", password_policy=policy("numeric", 6))
    old = {u: stored(shop, u) for u in ("part1", "part2", "part3")}
    more = make(shop, "part{1-6}", "gen-key-000010", password_policy=policy("numeric", 6), mode="partial")
    assert more.status_code == 200 and sorted(i["username"] for i in more.json()["items"]) == ["part4", "part5", "part6"]
    assert more.json()["duplicates"] == ["part1", "part2", "part3"]
    assert {u: stored(shop, u) for u in old} == old


def test_no_generated_password_reaches_a_log_the_audit_trail_the_history_or_an_export(shop, caplog):
    shop[0].state.wallet.admin_credit(shop[1], shop[2].id, 100000, "lab", "gen-funds-0002")
    with caplog.at_level(logging.DEBUG):
        made = make(shop, "quiet{01-40}", "gen-key-000011", password_policy=policy("mixed", 16, symbols=True))
    passwords = [i["password"] for i in made.json()["items"]]
    assert len(passwords) == 40 and all(len(p) == 16 for p in passwords)
    batch = made.json()["batch_id"]
    app, owner, isp, other, group, http, auth = shop
    with app.state.sessions() as db:
        trail = " ".join(f"{e.action} {e.detail}" for e in db.scalars(select(AuditEvent)).all())
    history = " ".join(http.get(path, headers=auth).text for path in (f"/api/customers/batches/{batch}?page_size=50", "/api/customers/batches"))
    files = [http.post("/api/customers/batches/export", headers=auth, json={"format": k, "ids": [batch], "locale": "en"}).content for k in ("xlsx", "pdf")]
    from openpyxl import load_workbook
    sheet_text = " ".join(str(c.value) for ws in load_workbook(io.BytesIO(files[0])).worksheets for row in ws.iter_rows() for c in row)
    for password in passwords:
        assert password not in caplog.text and password not in trail and password not in history and password not in sheet_text
        assert password.encode() not in files[1]
    ordinary = http.get("/api/customers", headers=auth, params={"q": "quiet", "page_size": 5}).text
    assert not any(p in ordinary for p in passwords)                                                           # the list never carries a password either


def test_without_delivery_the_response_carries_no_password_and_with_it_each_row_names_isp_group_and_status(shop):
    quiet = make(shop, "mute{1-3}", "gen-key-000012", password_policy=policy("numeric", 5), deliver_credentials=False)
    assert quiet.status_code == 200 and all("password" not in i for i in quiet.json()["items"])
    loud = make(shop, "loud{1-3}", "gen-key-000013", password_policy=policy("numeric", 5))
    row = loud.json()["items"][0]
    assert set(row) >= {"username", "password", "isp_name", "group_name", "status"} and row["status"] == "created"
    assert loud.headers["cache-control"] == "no-store"


def test_the_credential_export_is_permissioned_scoped_no_store_and_covers_a_whole_batch(shop):
    app, owner, isp, other, group, http, auth = shop
    app.state.wallet.admin_credit(owner, isp.id, 100000, "lab", "gen-funds-0003")
    made = make(shop, "sheet{001-600}", "gen-key-000014", password_policy=policy("numeric", 6))
    batch, mine = made.json()["batch_id"], {i["username"]: i["password"] for i in made.json()["items"]}
    got = http.post("/api/customers/credentials", headers=auth, json={"batch_id": batch, "format": "csv"})
    assert got.status_code == 200 and got.headers["cache-control"] == "no-store" and got.headers["content-type"].startswith("text/csv")
    lines = got.text.strip().splitlines()
    assert lines[0] == "username,password,isp,group,created_at,available" and len(lines) == 601             # a whole batch at once (the old cap was 500)
    rows = {l.split(",")[0]: l.split(",")[1] for l in lines[1:]}
    assert rows == mine
    assert all(isp.name in l and group.name in l for l in lines[1:])                                          # every row names its ISP and group
    d = app.state.directory
    reader = d.create_admin("plain-reader", "test-only", "reseller_admin", isp.id)
    token = http.post("/api/login", json={"username": "plain-reader", "password": "test-only"}).json()["token"]
    assert http.post("/api/customers/credentials", headers={"Authorization": "Bearer " + token}, json={"batch_id": batch, "format": "csv"}).status_code == 403    # no reveal permission
    assert http.post("/api/customers/credentials", json={"batch_id": batch}).status_code == 401
    assert http.post("/api/customers/credentials", headers=auth, json={"ids": list(range(501)), "format": "csv"}).status_code in {400, 422}                          # a hand-picked list stays at 500


# ------------------------------------------------------------------------------------------------------------- weak numeric PINs keep the existing protections


def test_a_short_numeric_pin_is_still_protected_by_the_login_rate_limits(tmp_path, monkeypatch):
    """A 3- or 4-digit PIN is allowed on purpose, and the guessing protections that already exist apply to it exactly as to any password: wrong answers are counted per source address and name
    (ng.clientapi.service.LOGIN_PAIR_FAILS), and the right PIN does not slip through the closed window. A caller whose address is unknown has no per-source count (by design, AP-SEC-05/17)."""
    monkeypatch.setenv("NG_TRUST_PROXY", "1")                                  # the proxy passes the caller's address in X-Real-IP
    from ng.clientapi import service as client_service
    from test_client_api import World
    world = World(tmp_path)
    assert world.configure(enabled=True).status_code == 200
    world.customer("pin-user", password="4821")

    def guess(pin):
        return world.http.post("/api/client/v1/login", json={"username": "pin-user", "password": pin}, headers={"x-real-ip": "198.51.100.9"}).status_code

    codes = [guess("0000") for _ in range(client_service.LOGIN_PAIR_FAILS + 7)]
    assert codes[0] == 401 and 429 in codes[client_service.LOGIN_PAIR_FAILS:]          # wrong guesses are counted and stopped
    assert guess("4821") == 429                                                  # and the right PIN does not slip through the closed window
