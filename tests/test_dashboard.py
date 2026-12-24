from fastapi.testclient import TestClient
from sqlalchemy import select
from ng.api.app import create_app
from ng.models import AdminPresence, AdminToken


def setup():
    app = create_app('sqlite://', 'test-radius')
    owner = app.state.directory.create_admin('owner', 'test-only', 'owner')
    http = TestClient(app)
    token = http.post('/api/login', json={'username':'owner','password':'test-only'}).json()['token']
    return app, owner, http, {'Authorization':'Bearer '+token}


def test_preferences_persist_per_admin_and_bad_layouts_are_refused():
    app, owner, http, auth = setup()
    assert not http.get('/api/dashboard/widgets/not-real',headers=auth).is_success
    changed = {'widgets':[{'id':'online','show':False,'enabled':True}], 'shortcuts':[{'id':'bulk','show':True,'enabled':True}]}
    assert http.put('/api/dashboard/preferences',headers=auth,json=changed).status_code==200
    assert not http.get('/api/dashboard/preferences',headers=auth).json()['widgets'][0]['show']
    other=app.state.directory.create_admin('other','test-only','owner')
    assert app.state.dashboard.layout(other)['widgets'][0]['show']                  # the other administrator still has the default
    assert http.put('/api/dashboard/preferences',headers=auth,json={'widgets':[{'id':'online','show':'yes'}]}).status_code==400


def test_authenticated_presence_and_revoked_token_not_online():
    app, owner, http, auth = setup()
    http.get('/api/dashboard/preferences',headers=auth)
    response=http.get('/api/dashboard/widgets/administrators',headers=auth)
    assert response.status_code==200, response.text
    assert response.json()['items'][0]['username']=='owner'
    with app.state.sessions() as db:
        assert db.scalar(select(AdminPresence))
        db.query(AdminToken).delete();db.commit()
    assert not app.state.dashboard.administrators(owner)['items']


def test_unavailable_is_not_zero_and_no_remote_inventory_calls():
    app, owner, http, auth = setup()
    app.state.tunnels.transport_factory=lambda *_: (_ for _ in ()).throw(AssertionError('No remote calls'))
    r=http.get('/api/dashboard/widgets/online?service=wireguard',headers=auth)
    assert r.status_code==200, r.text
    assert r.json()['total'] is None
    assert r.json()['by_family']['proxy'] is None
    r=http.get('/api/dashboard/widgets/infrastructure',headers=auth)
    assert r.status_code==200, r.text
    assert r.json()['source']=='stored_monitoring_only'


def test_the_theme_is_kept_per_administrator_validated_and_never_touches_the_dashboard_layout():
    app, owner, http, auth = setup()
    assert http.get('/api/me/appearance', headers=auth).json()['theme'] is None             # nothing chosen yet: the browser decides (System)
    assert http.put('/api/me/appearance', headers=auth, json={'theme': 'ocean'}).json()['theme'] == 'ocean'
    assert http.get('/api/me/appearance', headers=auth).json()['theme'] == 'ocean'          # restored on the next login, on any device
    for bad in ({'theme': 'neon'}, {'theme': 3}, {'colour': 'red'}, {'theme': 'ocean', 'x': 1}, {}):
        assert http.put('/api/me/appearance', headers=auth, json=bad).status_code == 400
    assert http.get('/api/me/appearance', headers=auth).json()['theme'] == 'ocean'          # a refused change leaves the saved one
    other = app.state.directory.create_admin('other', 'test-only', 'owner')
    assert app.state.dashboard.appearance(other)['theme'] is None                           # another administrator is unaffected
    layout = http.get('/api/dashboard/preferences', headers=auth).json()
    assert layout['version'] == 2 and not layout['customized']                             # the layout and the look are separate rows: choosing a theme saved no layout
    assert http.get('/api/me/appearance').status_code == 401                               # sign-in required
    assert set(http.get('/api/me/appearance', headers=auth).json()['themes']) == {'system', 'midnight', 'graphite', 'ocean', 'pearl', 'sand'}
