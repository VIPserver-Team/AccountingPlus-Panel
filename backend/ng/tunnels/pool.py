"""Which tunnels a Sanaei panel follows by itself: the tunnels of ITS OWN server (the source end) that are enabled, not removed, usable and have Ping Check on, in Distance order
(ties by name). The Owner controls it by creating, enabling, disabling and moving tunnels; nothing is assigned per panel."""
from sqlalchemy import select

from ng.models import Tunnel

USABLE = ("ready", "degraded", "stopped")


def server_pool(db, server_id: str | None) -> list:
    if not server_id:
        return []
    return list(db.scalars(select(Tunnel).where(Tunnel.source_id == server_id, Tunnel.state.in_(USABLE), Tunnel.ping_check == 1, Tunnel.enabled == 1)
                           .order_by(Tunnel.distance, Tunnel.name)).all())
