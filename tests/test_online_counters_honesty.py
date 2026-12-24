"""Online Users never presents "nothing was reported" as "zero traffic", and never invents a protocol.

A session whose router has sent no Interim-Update yet has no traffic counters (the accounting engine only stamps `last_event_at` when counters arrive). The row says so (`counters_reported`
False) so the page can show a dash instead of 0 B. A session whose protocol the router never named stays unclassified: IKEv2 and WireGuard are not in /ppp active and are never guessed."""
from ng.models import Nas, RadiusSession
from ng.timeutil import utcnow
from test_advanced_search import Shop


def test_a_session_without_counters_is_reported_as_such_and_a_session_with_counters_is_not(tmp_path):
    shop = Shop(tmp_path)
    shop.db(lambda db: db.add(Nas(id="nas-x", name="Server-ALI-Wireguard-02", radius_source_address="10.9.0.1", management_address="10.9.0.2", secret_ref="x", disconnect_port=3799, routeros_major=6)))
    for name, counters in (("fresh", False), ("counted", True)):
        shop.customer(name)
        def make(db, name=name, counters=counters):
            from sqlalchemy import select
            from ng.models import Customer
            customer = db.scalar(select(Customer).where(Customer.username == name))
            db.add(RadiusSession(id=f"s-{name}", customer_id=customer.id, nas_id="nas-x", boot_id=1, acct_session_id=f"id-{name}", attempt_key=f"k-{name}", state="open", username=name,
                                 started_at=utcnow(), last_event_at=utcnow() if counters else None, billed_in=631262 if counters else 0, billed_out=10132883 if counters else 0))
        shop.db(make)
    body = shop.http.get("/api/sessions", headers=shop.owner, params={"open_only": "true", "page": 1, "page_size": 50, "phase": "established"}).json()
    rows = {item["username"]: item for item in body["items"]}
    assert rows["fresh"]["counters_reported"] is False and rows["fresh"]["billed_in"] == 0
    assert rows["counted"]["counters_reported"] is True and rows["counted"]["billed_in"] == 631262
    assert rows["fresh"]["access_protocol"] == "" and rows["counted"]["access_protocol"] == ""             # nothing named the service: no label is made up
