"""Application adapter. Run as the service user; sensitive input arrives on stdin."""
import json
import sys
from pathlib import Path

from sqlalchemy import delete, func, select, text

from ng.db import create_schema, make_engine, make_sessions
from ng.domain.directory import Directory
from ng.models import Admin, AdminToken, Customer, Group, Nas, RadiusSession, Reseller
from ng.security.passwords import hash_password
from ng.security.secrets import FileSecretStore


def execute(action, data, config=Path('/etc/vpnplus-nextgen'), state=Path('/var/lib/vpnplus-nextgen')):
    engine = make_engine((config / 'database.url').read_text().strip())
    sessions = make_sessions(engine)
    directory = Directory(sessions, FileSecretStore(state / 'secrets'))
    try:
        if action == 'initialize':
            create_schema(engine)
            with sessions() as db:
                for model in (Admin, Customer, Group, Nas, RadiusSession, Reseller):
                    if db.scalar(select(func.count()).select_from(model)):
                        raise ValueError('fresh_database_not_empty')
            owner = directory.create_admin(data['username'], data['password'], 'owner')
            from ng.backup.archive import ensure_key
            ensure_key(config / 'backup.key')
            return {'owner_id': owner.id, 'fresh': True}
        if action == 'migrate':
            create_schema(engine)
        if action == 'reset-password':
            with sessions.begin() as db:
                owners = db.scalars(select(Admin).where(Admin.role == 'owner').limit(2).with_for_update()).all()
                if not owners:
                    raise ValueError('owner_not_found')
                if len(owners) != 1:
                    raise ValueError('owner_identity_ambiguous')
                owner = owners[0]
                owner.password_hash = hash_password(data['password'])
                db.execute(delete(AdminToken).where(AdminToken.admin_id == owner.id))
                directory._audit(db, owner.id, 'admin.password.reset', 'admin', owner.id, {'via': 'installer'})
                return {'owner_username': owner.username}
        with sessions() as db:
            counts = {model.__tablename__: db.scalar(select(func.count()).select_from(model))
                      for model in (Admin, Customer, Group, Nas, RadiusSession, Reseller)}
            schema = db.execute(text("SELECT value FROM schema_meta WHERE key='schema_version'")).scalar_one()
        return {'schema': schema, 'counts': counts}
    finally:
        engine.dispose()


if __name__ == '__main__':
    try:
        print(json.dumps(execute(sys.argv[1], json.load(sys.stdin))))
    except Exception:
        # Exception strings from SQL drivers may contain credentials. Never echo them.
        print('Application initialization/check failed; inspect protected local state.', file=sys.stderr)
        sys.exit(1)
