"""Historical pre-/18 records, inserted as a migration fixture rather than new-group API requests."""
import uuid
from ng.models import WgGroup, WgMember
from ng.wireguard.keys import public_from_private


def legacy_group(http, payload):
    service = http.app.state.wireguard
    private, _ = service.keygen()
    with service.sessions() as db:
        row = WgGroup(id=uuid.uuid4().hex, name=payload['name'], subnet=payload['subnet'],
                      listen_port=payload.get('listen_port', 51820), public_key=public_from_private(private),
                      private_ref=service.secrets.put(private.encode()))
        db.add(row)
        db.flush()
        for sid in payload['server_ids']:
            db.add(WgMember(id=uuid.uuid4().hex, group_id=row.id, server_id=sid))
        db.commit()
        return service._group_view(db, row)
