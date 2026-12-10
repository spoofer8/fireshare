"""Default-deny for the whole API: nothing is viewable without a session.

Turned on with OIDC_REQUIRE_LOGIN=1. An /api request without a session gets 401 unless it
matches ALLOWED, which is only the sign-in endpoints. Requests with a Bearer upload token go
on to the upload-token routes, which check the token themselves. Media files are gated by
nginx, which asks /api/session/check (through the same gate) before serving anything.
"""
import os
import re

from flask import Response, request
from flask_login import current_user

ALLOWED = [
    ('GET', r'/api/loggedin'),
    ('POST', r'/api/login'),
    ('POST', r'/api/login/mfa'),
    ('POST', r'/api/logout'),
    ('GET', r'/api/oidc/(login|callback|status)'),
]

# Only these routes accept a Bearer upload token in place of a session.
TOKEN_PREFIX = '/api/upload/token'


def _allowed(method, path):
    return any(m == method and re.fullmatch(p, path) for m, p in ALLOWED)


def install(app):
    @app.before_request
    def require_sign_in():
        if os.environ.get('OIDC_REQUIRE_LOGIN') != '1':
            return None
        if not request.path.startswith('/api/') or request.method == 'OPTIONS':
            return None
        if current_user.is_authenticated:
            return None
        if request.path.startswith(TOKEN_PREFIX) and request.headers.get('Authorization', '').startswith('Bearer '):
            return None
        if _allowed(request.method, request.path):
            return None
        return Response(response='Sign in to continue.', status=401)

    # nginx calls this before it serves a media file. Anonymous requests never get here
    # (the gate above answers 401 first), so reaching it means a session.
    @app.route('/api/session/check')
    def session_check():
        return Response(status=204 if current_user.is_authenticated else 401)
