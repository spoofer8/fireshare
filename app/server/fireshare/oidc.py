"""Sign-in with Casdoor (OpenID Connect).

A Casdoor user is linked to a Fireshare user by the token's `sub` claim, never by
username or email. Casdoor roles and groups pick the Fireshare permission preset and
the admin flag, and both are applied again on every sign-in. Local password sign-in
is unchanged, so the local admin stays usable as break-glass.

Configuration, read from the environment on each request:
  OIDC_CLIENT_ID, OIDC_CLIENT_SECRET  the Casdoor application's credentials
  OIDC_ISSUER        the `iss` Casdoor puts in its tokens
  OIDC_PUBLIC_URL    Casdoor as the browser reaches it (the login redirect)
  OIDC_INTERNAL_URL  Casdoor as this server reaches it (token, keys, account)
  OIDC_REDIRECT_URI  this server's callback, exactly as registered in Casdoor
"""
import base64
import hashlib
import os
import secrets
from urllib.parse import urlencode, urlparse

import jwt
import requests
from flask import Blueprint, Response, redirect, request, session
from flask_login import login_user

from . import db, logger
from . import permissions as fs_permissions
from .auth import _record_login
from .models import User

oidc = Blueprint('oidc', __name__)

ADMIN_ROLE = 'fs-admin'
# Highest first. A Casdoor role or group name maps to a permission preset.
ROLE_PRESETS = [
    ('fs-curator', 'curator'),
    ('fs-contributor', 'contributor'),
    ('fs-viewer', 'viewer'),
]
TIMEOUT = 10


def _env(name):
    return os.environ.get(name, '')


def enabled():
    return bool(_env('OIDC_CLIENT_ID') and _env('OIDC_CLIENT_SECRET'))


def decide_access(names):
    """(admin, preset) for the Casdoor role/group names a user holds, or None to refuse."""
    if ADMIN_ROLE in names:
        return True, None
    for role, preset in ROLE_PRESETS:
        if role in names:
            return False, preset
    return None


def account_names(account):
    """Role and group names from Casdoor's account record. Groups are 'owner/name'."""
    names = set()
    for role in account.get('roles') or []:
        if isinstance(role, dict) and role.get('name'):
            names.add(role['name'])
    for group in account.get('groups') or []:
        if isinstance(group, str) and group:
            names.add(group.split('/')[-1])
    return names


def verify_id_token(id_token, nonce):
    """Check the ID token's signature, audience, issuer and nonce; return its claims."""
    internal = _env('OIDC_INTERNAL_URL')
    discovery = requests.get(internal + '/.well-known/openid-configuration', timeout=TIMEOUT)
    discovery.raise_for_status()
    jwks_path = urlparse(discovery.json()['jwks_uri']).path
    key = jwt.PyJWKClient(internal + jwks_path).get_signing_key_from_jwt(id_token).key
    claims = jwt.decode(id_token, key, algorithms=['RS256'],
                        audience=_env('OIDC_CLIENT_ID'), issuer=_env('OIDC_ISSUER'))
    if claims.get('nonce') != nonce:
        raise ValueError('nonce mismatch')
    return claims


def _exchange_code(code, verifier):
    resp = requests.post(_env('OIDC_INTERNAL_URL') + '/api/login/oauth/access_token', data={
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': _env('OIDC_REDIRECT_URI'),
        'client_id': _env('OIDC_CLIENT_ID'),
        'client_secret': _env('OIDC_CLIENT_SECRET'),
        'code_verifier': verifier,
    }, timeout=TIMEOUT)
    resp.raise_for_status()
    return resp.json()


def _fetch_account(access_token):
    resp = requests.get(_env('OIDC_INTERNAL_URL') + '/api/get-account',
                        headers={'Authorization': 'Bearer ' + access_token}, timeout=TIMEOUT)
    resp.raise_for_status()
    body = resp.json()
    if body.get('status') != 'ok':
        raise ValueError('Casdoor account lookup failed')
    return body.get('data') or {}


def _link_user(sub, account):
    """The Fireshare user for this Casdoor subject, created on first sign-in."""
    user = User.query.filter_by(oidc_sub=sub).first()
    if user:
        return user
    # A new account never takes over an existing username, so a local user cannot be
    # claimed by a Casdoor account that happens to share the name.
    base = fs_permissions.normalize_username(account.get('name') or '') or 'user'
    if fs_permissions.username_error(base):
        base = 'user'
    username = base
    while User.query.filter(db.func.lower(User.username) == username.lower()).first():
        username = f'{base}-{secrets.token_hex(2)}'
    user = User(username=username, oidc_sub=sub, password=None, admin=False,
                display_name=(account.get('displayName') or None))
    db.session.add(user)
    return user


def _apply_access(user, admin, preset):
    user.admin = admin
    user.permissions = None if admin else fs_permissions.serialize_permissions(
        list(fs_permissions.PRESETS[preset]))


@oidc.route('/api/oidc/status')
def oidc_status():
    return {'enabled': enabled()}


def safe_next(value):
    """A path on this site to return to after sign-in, or None. Anything else is dropped,
    so the sign-in cannot be used to send people to another site."""
    if not isinstance(value, str) or len(value) > 2048:
        return None
    if not value.startswith('/') or value.startswith('//') or value.startswith('/\\'):
        return None
    if any(ord(ch) < 32 for ch in value):
        return None
    return value


@oidc.route('/api/oidc/login')
def oidc_login():
    if not enabled():
        return Response(status=404)
    verifier = secrets.token_urlsafe(64)
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    session['oidc'] = {'state': state, 'nonce': nonce, 'verifier': verifier,
                       'next': safe_next(request.args.get('next'))}
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    query = urlencode({
        'client_id': _env('OIDC_CLIENT_ID'),
        'response_type': 'code',
        'redirect_uri': _env('OIDC_REDIRECT_URI'),
        'scope': 'openid profile email',
        'state': state,
        'nonce': nonce,
        'code_challenge': challenge,
        'code_challenge_method': 'S256',
    })
    return redirect(f"{_env('OIDC_PUBLIC_URL')}/login/oauth/authorize?{query}")


@oidc.route('/api/oidc/callback')
def oidc_callback():
    pending = session.pop('oidc', None)
    code = request.args.get('code')
    if not enabled() or not pending or not code or request.args.get('state') != pending['state']:
        return Response(response='Sign-in expired or was cancelled. Try again.', status=400)
    try:
        tokens = _exchange_code(code, pending['verifier'])
        claims = verify_id_token(tokens['id_token'], pending['nonce'])
        account = _fetch_account(tokens['access_token'])
    except Exception as ex:
        logger.warning(f'OIDC sign-in failed: {ex}')
        return Response(response='Sign-in failed.', status=401)

    access = decide_access(account_names(account))
    if access is None:
        return Response(response='Your Casdoor account has no Fireshare role.', status=403)
    user = _link_user(claims['sub'], account)
    if user.disabled:
        return Response(response='This account is disabled.', status=403)
    _apply_access(user, *access)
    login_user(user, remember=True)
    _record_login(user)
    return redirect(pending.get('next') or '/')
