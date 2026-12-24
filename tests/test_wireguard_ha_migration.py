"""Disposable local upgrade from schema 23 (production) to 24, with no key or address rewriting."""
import pytest
from sqlalchemy import inspect, text
from ng.db import make_engine
from ng.migrate import migrate, MigrationError, MIGRATIONS


def schema23(tmp_path):
    engine = make_engine('sqlite:///' + str(tmp_path / 'upgrade.sqlite'))
    migrate(engine)
    # Emulate schema 23 (before the WireGuard step) using a disposable file database only.
    with engine.begin() as c:
        c.execute(text("DELETE FROM schema_migrations WHERE version=24"))
        for table, columns in {
            'wg_groups': ['endpoint_domain','dns_json','allowed_ips_json','enabled','address_mode'],
            'wg_members': ['active','replaces_server_id','routes_approved_at','routes_approved_by'],
            'wg_servers': ['ssh_credential_ref'],
        }.items():
            for column in columns: c.execute(text(f'ALTER TABLE {table} DROP COLUMN {column}'))
        c.execute(text('DROP INDEX wg_peer_address_unique'))
        c.execute(text('DROP INDEX wg_customer_group_unique'))
        c.execute(text('DROP TABLE wg_allocation_guard'))
        c.execute(text("INSERT INTO wg_groups(id,name,subnet,listen_port,public_key,private_ref,created_at) VALUES ('g','old','10.66.66.0/24',51830,'public-unchanged','ref-unchanged','2026-01-01')"))
        c.execute(text("INSERT INTO wg_peers(id,name,group_id,public_key,private_ref,tunnel_address,enabled,policy_state,marker,created_at) VALUES ('p','old','g','peer-public','peer-ref','10.66.66.2',1,'','acctplus-wg:old','2026-01-01')"))
    return engine


def test_upgrade_preserves_legacy_pool_keys_addresses_and_old_checksums(tmp_path):
    engine = schema23(tmp_path)
    assert migrate(engine) == ['wireguard_shared_ha']
    assert migrate(engine) == []
    with engine.connect() as c:
        row = c.execute(text('SELECT subnet,public_key,private_ref,address_mode FROM wg_groups')).one()
        assert tuple(row) == ('10.66.66.0/24','public-unchanged','ref-unchanged','legacy_subnet')
        assert c.execute(text('SELECT tunnel_address FROM wg_peers')).scalar() == '10.66.66.2'
        checksums = dict(c.execute(text('SELECT version,checksum FROM schema_migrations')).all())
        assert all(checksums[m.version] == m.checksum for m in MIGRATIONS)


def test_upgrade_stops_on_duplicate_allocations_instead_of_renumbering(tmp_path):
    engine = schema23(tmp_path)
    with engine.begin() as c:
        c.execute(text("INSERT INTO wg_peers(id,name,group_id,public_key,private_ref,tunnel_address,enabled,policy_state,marker,created_at) VALUES ('p2','duplicate','g','key2','ref2','10.66.66.2',1,'','acctplus-wg:other','2026-01-01')"))
    with pytest.raises(MigrationError, match='wireguard_duplicate_allocations_need_owner_review'):
        migrate(engine)
    with engine.connect() as c:
        assert c.execute(text('SELECT COUNT(*) FROM wg_peers')).scalar() == 2


def test_upgrade_leaves_every_new_table_empty_so_the_deploy_rehearsal_counts_match(tmp_path):
    from ng.backup.service import _counts_match
    from ng.backup.snapshot import table_counts
    from ng.models import Base
    engine = schema23(tmp_path)
    present = set(inspect(engine).get_table_names())
    with engine.connect() as c:
        backup_counts = {t.name: c.execute(text(f'SELECT COUNT(*) FROM "{t.name}"')).scalar() for t in Base.metadata.sorted_tables if t.name in present}
    migrate(engine)
    assert _counts_match(backup_counts, table_counts(engine))
