"""BUG-004 compatibility with schema 63 and the existing job engines (no remote calls)."""
from ng.models import RemoteSetting
from ng.ras.server_setup import ServerSetupService
from tests.test_sanaei_bulk import world, start  # noqa: F401


def test_auto_group_uses_valid_semantic_key_and_preserves_legacy_setting(world):
    w = world
    setup = w.app.state.setup
    assert len(setup.AUTO_GROUP_KEY) <= RemoteSetting.__table__.c.id.type.length
    with w.app.state.sessions() as db:
        db.add(RemoteSetting(id=setup.LEGACY_AUTO_GROUP_KEY, enabled=1, changed_by='legacy-owner', note='preserved'))
        db.commit()
    assert w.http.get('/api/sanaei/auto-group', headers=w.auth).json()['enabled'] is True
    response = w.http.put('/api/sanaei/auto-group', headers=w.auth, json={'enabled': False})
    assert response.status_code == 200 and response.json()['enabled'] is False
    with w.app.state.sessions() as db:
        row = db.get(RemoteSetting, setup.AUTO_GROUP_KEY)
        assert row.note == 'preserved'
        assert db.get(RemoteSetting, setup.LEGACY_AUTO_GROUP_KEY) is None


def test_provisioning_does_not_shadow_native_sanaei_jobs_or_generic_resume(world):
    import pytest
    w = world
    w.app.state.sanaei_bulk._launch = lambda _: None
    job = start(w).json()
    # Existing customer-bulk runner must not claim this specialized action.
    assert w.app.state.bulk.resume() == 0
    with pytest.raises(ValueError, match='job_missing'):
        w.app.state.bulk.run(job['id'])
    assert w.http.get('/api/sanaei/proxy-jobs/' + job['id'], headers=w.auth).status_code == 200
    # The migration/backup engine still owns its original URL and refuses this other job type.
    assert w.http.get('/api/sanaei/jobs/' + job['id'], headers=w.auth).status_code == 400
    routes = [(tuple(sorted(getattr(r, 'methods', []))), r.path) for r in w.app.routes]
    assert len(routes) == len(set(routes))


def test_a_second_worker_never_marks_a_live_proxy_job_interrupted(world):
    from ng.coordination import HeldLock
    from ng.ras.sanaei_bulk import SanaeiBulk
    w = world
    w.app.state.sanaei_bulk._launch = lambda _: None
    job = start(w).json()
    alive = HeldLock(w.app.state.sessions.kw.get('bind'), 'sanaei-proxy-job:' + job['id'])
    assert alive.acquire()
    try:
        second = SanaeiBulk(w.app.state.ras)
        actor = w.app.state.directory.actor(w.auth['Authorization'][7:])
        assert second.get(actor, job['id'])['status'] == 'queued'
    finally:
        alive.release()
    restarted = SanaeiBulk(w.app.state.ras)
    assert restarted.get(actor, job['id'])['status'] == 'failed'
