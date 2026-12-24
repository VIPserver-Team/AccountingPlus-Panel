"""One shared usage for a customer: the traffic of Classic VPN (RADIUS accounting, already in `customers.bytes_in/out`), of a Sanaei panel client and of a WireGuard peer all count against
the same traffic quota (Owner, final directive 2026-11-18). RADIUS accounting writes its own counters; the other two families are READ from the panel / the router as cumulative counters, so
what is merged here is the DIFFERENCE since the last reading that was already merged.

Rules, each of them a way to get the number wrong if skipped:
* A reading is merged once. The merge claims the reading with a compare-and-set on the stored baseline, so two observations of the same counter (the sync and a job, a retry) cannot both add it.
* A counter that went BACKWARDS was reset (a panel client reset, a router restarted, a peer re-created): what it shows now is new traffic, so it is added in full.
* The first reading of a new client or peer counts from zero; rows that existed when this was introduced were baselined to their counters by the migration, so no history is added.
* Direction: `in` is what the customer uploaded (panel `up`, router `rx`), `out` what was sent to the customer (panel `down`, router `tx`). The quota uses the total.
* Counters are bytes, as the panel and the router report them; there is no unit conversion here to get wrong.
* Merging is ACCOUNTING. Enforcement stays separate: the shared total is what `binding_quota` / `evaluate_customer` compare with the quota, so exhausting it stops Classic at the next accounting update and
  switches the peer / client off at the next sync (a latency of one sync interval), never instantly.
"""
from sqlalchemy import select, update

from ng.domain.quotas import apply_usage
from ng.models import Customer, Group, RasAssignment, WgPlacement
from ng.timeutil import utcnow


def delta(current: int, counted: int) -> int:
    """What a cumulative counter gained since it was last merged. A counter that is below its baseline was reset: all of it is new."""
    current, counted = max(0, int(current or 0)), max(0, int(counted or 0))
    return current - counted if current >= counted else current


def merge_assignment(db, item: RasAssignment, up: int, down: int) -> tuple[int, int]:
    """Merge a panel client's cumulative up / down into its customer's shared usage. Returns the (in, out) bytes added (0, 0 when this reading was already merged)."""
    up, down = max(0, int(up or 0)), max(0, int(down or 0))
    before_in, before_out = int(item.counted_in or 0), int(item.counted_out or 0)
    d_in, d_out = delta(up, before_in), delta(down, before_out)
    claimed = db.execute(update(RasAssignment).where(RasAssignment.id == item.id, RasAssignment.counted_in == before_in, RasAssignment.counted_out == before_out)
                         .values(counted_in=up, counted_out=down).execution_options(synchronize_session=False)).rowcount
    db.expire(item, ["counted_in", "counted_out"])                 # re-read the two baselines later; pending changes of the object itself are left alone
    if claimed != 1:
        return 0, 0
    _add_usage(db, item.customer_id, d_in, d_out)
    return d_in, d_out


def merge_placement(db, placement: WgPlacement, customer_id: str, rx: int, tx: int) -> tuple[int, int]:
    """Merge a WireGuard peer's cumulative rx / tx (as read from the router) into its customer's shared usage."""
    rx, tx = max(0, int(rx or 0)), max(0, int(tx or 0))
    before_rx, before_tx = int(placement.counted_rx or 0), int(placement.counted_tx or 0)
    d_in, d_out = delta(rx, before_rx), delta(tx, before_tx)
    claimed = db.execute(update(WgPlacement).where(WgPlacement.id == placement.id, WgPlacement.counted_rx == before_rx, WgPlacement.counted_tx == before_tx)
                         .values(counted_rx=rx, counted_tx=tx).execution_options(synchronize_session=False)).rowcount
    db.expire(placement, ["counted_rx", "counted_tx"])             # pending changes of the placement (state, drift, counters) are left alone: they are written when the caller commits
    if claimed != 1:
        return 0, 0
    _add_usage(db, customer_id, d_in, d_out)
    return d_in, d_out


def _add_usage(db, customer_id: str, incoming: int, outgoing: int) -> None:
    if not (incoming or outgoing):
        return
    customer = db.scalar(select(Customer).where(Customer.id == customer_id)
                         .with_for_update().execution_options(populate_existing=True))
    if customer is None:
        return
    customer.bytes_in += incoming
    customer.bytes_out += outgoing
    group = db.get(Group, customer.group_id)
    if group is not None:
        apply_usage(db, customer, group, incoming + outgoing, 0, utcnow())
    db.flush()  # Reconciliation can refresh the customer before making the enable/disable decision.
