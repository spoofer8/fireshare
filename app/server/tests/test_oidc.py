import json
import time

import os

import jwt
import pytest
from flask_migrate import upgrade
from cryptography.hazmat.primitives.asymmetric import rsa

from fireshare import create_app, db
from fireshare import oidc
from fireshare import permissions as fs_permissions
from fireshare.models import User

MIGRATIONS = os.path.join(os.path.dirname(__file__), '..', '..', '..', 'migrations')
ISSUER = 'https://sso.example.test'
CLIENT_ID = 'fs-client'


@pytest.fixture()
def app(tmp_path, monkeypatch):
    data = tmp_path / 'data'
    data.mkdir()
    monkeypatch.setenv('DATA_DIRECTORY', str(data))
    monkeypatch.setenv('VIDEO_DIRECTORY', str(tmp_path / 'videos'))
    monkeypatch.setenv('PROCESSED_DIRECTORY', str(tmp_path / 'processed'))
    monkeypatch.setenv('IMAGE_DIRECTORY', str(tmp_path / 'images'))
    monkeypatch.setenv('OIDC_CLIENT_ID', CLIENT_ID)
    monkeypatch.setenv('OIDC_CLIENT_SECRET', 'not-a-real-secret')
    monkeypatch.setenv('OIDC_ISSUER', ISSUER)
    monkeypatch.setenv('OIDC_PUBLIC_URL', ISSUER)
    monkeypatch.setenv('OIDC_INTERNAL_URL', 'http://casdoor.internal:8000')
    monkeypatch.setenv('OIDC_REDIRECT_URI', 'https://fs.example.test/api/oidc/callback')
    app = create_app()
    with app.app_context():
        upgrade(directory=MIGRATIONS)  # the real migration chain, ending in oidc_sub
    # The factory's startup patches (e.g. video_info.password_hash) only apply once the
    # tables exist, which they do after the migrations, so build the app again.
    app = create_app()
    app.config['TESTING'] = True
    return app


@pytest.fixture()
def client(app):
    return app.test_client()


def _start_login(client):
    """Begin a sign-in so the session holds a state and nonce, and return them."""
    client.get('/api/oidc/login')
    with client.session_transaction() as sess:
        return sess['oidc']


def _sign_in(client, monkeypatch, *, sub='sub-1', name='alice', roles=(), groups=(), nonce=None):
    """Run the callback with Casdoor's answers stubbed. Returns the response."""
    pending = _start_login(client)
    monkeypatch.setattr(oidc, '_exchange_code', lambda code, verifier: {
        'id_token': 'unused', 'access_token': 'unused'})
    monkeypatch.setattr(oidc, 'verify_id_token', lambda tok, n: {'sub': sub})
    monkeypatch.setattr(oidc, '_fetch_account', lambda tok: {
        'name': name, 'displayName': name.title(),
        'roles': [{'name': r} for r in roles], 'groups': list(groups)})
    return client.get(f'/api/oidc/callback?code=abc&state={pending["state"]}')


def test_decide_access_maps_highest_role():
    assert oidc.decide_access({'fs-admin', 'fs-viewer'}) == (True, None)
    assert oidc.decide_access({'fs-curator'}) == (False, 'curator')
    assert oidc.decide_access({'fs-contributor', 'fs-viewer'}) == (False, 'contributor')
    assert oidc.decide_access({'fs-viewer'}) == (False, 'viewer')
    assert oidc.decide_access({'some-other-role'}) is None
    assert oidc.decide_access(set()) is None


def test_account_names_reads_roles_and_group_leaf_names():
    account = {'roles': [{'name': 'fs-curator'}, 'not-a-dict'], 'groups': ['umair-cloud/fs-viewer']}
    assert oidc.account_names(account) == {'fs-curator', 'fs-viewer'}


def test_verify_id_token_checks_signature_audience_and_nonce(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    claims = {'iss': ISSUER, 'aud': CLIENT_ID, 'sub': 'abc', 'nonce': 'n1', 'iat': now, 'exp': now + 60}
    token = jwt.encode(claims, key, algorithm='RS256')

    class FakeKey:
        def __init__(self, k): self.key = k

    class FakeJwks:
        def __init__(self, uri): pass
        def get_signing_key_from_jwt(self, tok): return FakeKey(key.public_key())

    class FakeResponse:
        def raise_for_status(self): pass
        def json(self): return {'jwks_uri': 'https://sso.example.test/.well-known/jwks'}

    monkeypatch.setenv('OIDC_CLIENT_ID', CLIENT_ID)
    monkeypatch.setenv('OIDC_ISSUER', ISSUER)
    monkeypatch.setenv('OIDC_INTERNAL_URL', 'http://casdoor.internal:8000')
    monkeypatch.setattr(oidc.requests, 'get', lambda *a, **k: FakeResponse())
    monkeypatch.setattr(oidc.jwt, 'PyJWKClient', FakeJwks)

    assert oidc.verify_id_token(token, 'n1')['sub'] == 'abc'
    with pytest.raises(ValueError):
        oidc.verify_id_token(token, 'other-nonce')
    wrong_aud = jwt.encode(dict(claims, aud='someone-else'), key, algorithm='RS256')
    with pytest.raises(jwt.InvalidAudienceError):
        oidc.verify_id_token(wrong_aud, 'n1')


def test_callback_rejects_a_bad_state(client, monkeypatch):
    _start_login(client)
    resp = client.get('/api/oidc/callback?code=abc&state=forged')
    assert resp.status_code == 400


def test_no_fireshare_role_means_no_account(client, monkeypatch, app):
    resp = _sign_in(client, monkeypatch, sub='no-role', roles=['some-other-role'])
    assert resp.status_code == 403
    with app.app_context():
        assert User.query.filter_by(oidc_sub='no-role').first() is None


def test_viewer_role_creates_linked_user_without_password(client, monkeypatch, app):
    resp = _sign_in(client, monkeypatch, sub='sub-viewer', name='bob', roles=['fs-viewer'])
    assert resp.status_code == 302
    with app.app_context():
        user = User.query.filter_by(oidc_sub='sub-viewer').one()
        assert user.username == 'bob'
        assert user.password is None
        assert user.admin is False
        assert fs_permissions.parse_permissions(user.permissions) == set(fs_permissions.PRESETS['viewer'])


def test_role_changes_apply_on_next_sign_in(client, monkeypatch, app):
    _sign_in(client, monkeypatch, sub='sub-2', name='carol', roles=['fs-viewer'])
    _sign_in(client, monkeypatch, sub='sub-2', name='carol', roles=['fs-curator'])
    with app.app_context():
        user = User.query.filter_by(oidc_sub='sub-2').one()
        assert set(fs_permissions.parse_permissions(user.permissions)) == set(fs_permissions.PRESETS['curator'])
        assert user.admin is False
    _sign_in(client, monkeypatch, sub='sub-2', name='carol', roles=['fs-admin'])
    with app.app_context():
        assert User.query.filter_by(oidc_sub='sub-2').one().admin is True


def test_link_is_by_subject_not_username(client, monkeypatch, app):
    _sign_in(client, monkeypatch, sub='sub-3', name='dave', roles=['fs-viewer'])
    _sign_in(client, monkeypatch, sub='sub-3', name='renamed', roles=['fs-viewer'])
    with app.app_context():
        assert User.query.filter_by(oidc_sub='sub-3').count() == 1
        assert User.query.filter_by(username='dave').count() == 1


def test_new_account_never_takes_an_existing_local_username(client, monkeypatch, app):
    with app.app_context():
        db.session.add(User(username='erin', password='x', admin=False))
        db.session.commit()
    _sign_in(client, monkeypatch, sub='sub-4', name='erin', roles=['fs-viewer'])
    with app.app_context():
        local = User.query.filter_by(username='erin').one()
        assert local.oidc_sub is None and local.password == 'x'
        assert User.query.filter_by(oidc_sub='sub-4').one().username != 'erin'


def test_local_password_login_does_not_work_for_sso_users(client, monkeypatch, app):
    _sign_in(client, monkeypatch, sub='sub-5', name='frank', roles=['fs-viewer'])
    resp = client.post('/api/login', data=json.dumps({'username': 'frank', 'password': 'anything'}),
                       content_type='application/json')
    assert resp.status_code == 401


def test_disabled_account_is_refused(client, monkeypatch, app):
    _sign_in(client, monkeypatch, sub='sub-6', name='gina', roles=['fs-viewer'])
    with app.app_context():
        User.query.filter_by(oidc_sub='sub-6').one().disabled = True
        db.session.commit()
    resp = _sign_in(client, monkeypatch, sub='sub-6', name='gina', roles=['fs-viewer'])
    assert resp.status_code == 403


def test_status_reports_enabled(client):
    assert client.get('/api/oidc/status').get_json() == {'enabled': True}


def test_gate_blocks_listings_without_a_session(client, monkeypatch):
    monkeypatch.setenv('OIDC_REQUIRE_LOGIN', '1')
    for path in ['/api/folders', '/api/tags', '/api/games', '/api/videos/dates', '/api/feed/rss',
                 '/api/videos/public', '/api/admin/users']:
        assert client.get(path).status_code == 401, path


def test_gate_lets_only_sign_in_endpoints_through(client, monkeypatch):
    monkeypatch.setenv('OIDC_REQUIRE_LOGIN', '1')
    for path in ['/api/loggedin', '/api/oidc/status']:
        assert client.get(path).status_code != 401, path
    for path in ['/api/config', '/api/release-notes', '/api/video?id=x', '/api/video/details/x',
                 '/api/video/poster?id=x', '/api/image?id=x', '/api/game/assets/1/a.webp', '/api/feed/rss']:
        assert client.get(path).status_code == 401, path


def test_bearer_token_passes_only_on_upload_token_paths(client, monkeypatch):
    monkeypatch.setenv('OIDC_REQUIRE_LOGIN', '1')
    bearer = {'Authorization': 'Bearer not-a-real-token'}
    assert client.get('/api/folders', headers=bearer).status_code == 401
    assert client.get('/api/video/details/x', headers=bearer).status_code == 401
    resp = client.get('/api/upload/token/options', headers=bearer)
    assert resp.get_data(as_text=True) != 'Sign in to continue.'


def test_gate_is_off_unless_enabled(client, monkeypatch):
    monkeypatch.delenv('OIDC_REQUIRE_LOGIN', raising=False)
    assert client.get('/api/folders').status_code != 401


def test_share_page_reads_need_a_session():
    from fireshare import access
    assert not access._allowed('GET', '/api/video/details/abc123')
    assert not access._allowed('GET', '/api/videos/abc123/game')
    assert not access._allowed('GET', '/api/videos/abc123/tags')
    assert access._allowed('GET', '/api/loggedin')


def test_safe_next_only_keeps_local_paths():
    from fireshare.oidc import safe_next
    assert safe_next('/watch/abc') == '/watch/abc'
    assert safe_next('/videos?tag=x') == '/videos?tag=x'
    for bad in ['https://evil.example/x', '//evil.example', '/\\evil.example', 'javascript:alert(1)',
                '/ok\r\nSet-Cookie: x=1', None, '', 'relative/path']:
        assert safe_next(bad) is None, bad


def test_login_returns_to_the_requested_link(client, monkeypatch, app):
    client.get('/api/oidc/login?next=/watch/abc123')
    with client.session_transaction() as sess:
        assert sess['oidc']['next'] == '/watch/abc123'
    pending = _start_login(client)
    client.get('/api/oidc/login?next=https://evil.example/')
    with client.session_transaction() as sess:
        assert sess['oidc']['next'] is None
    monkeypatch.setattr(oidc, '_exchange_code', lambda code, verifier: {'id_token': 'x', 'access_token': 'y'})
    monkeypatch.setattr(oidc, 'verify_id_token', lambda tok, n: {'sub': 'sub-next'})
    monkeypatch.setattr(oidc, '_fetch_account', lambda tok: {'name': 'nina', 'roles': [{'name': 'fs-viewer'}]})
    client.get('/api/oidc/login?next=/watch/abc123')
    with client.session_transaction() as sess:
        state = sess['oidc']['state']
    resp = client.get(f'/api/oidc/callback?code=abc&state={state}')
    assert resp.status_code == 302 and resp.headers['Location'].endswith('/watch/abc123')
