"""Default-deny for the API, for deployments where sign-in is the only lock.

Turned on with OIDC_REQUIRE_LOGIN=1. An API request without a session gets 401 unless it
matches ALLOWED: the sign-in and config endpoints, and the item-level routes that share
links use (one video or image by id, its poster, its password unlock, view counts).
Listings (folders, tags, games, dates, feeds) need a session. Bearer requests go on to the
route, which checks its own upload token. Every allowed route still enforces its own
checks, so an allowed route is not an open one.
"""
import os
import re

from flask import Response, request
from flask_login import current_user

ALLOWED = [
    ('GET', r'/api/config'),
    ('GET', r'/api/loggedin'),
    ('POST', r'/api/login'),
    ('POST', r'/api/login/mfa'),
    ('POST', r'/api/logout'),
    ('GET', r'/api/oidc/(login|callback|status)'),
    ('GET', r'/api/release-notes'),
    # Share links: one item by id, and its poster, unlock and view counts.
    ('GET', r'/api/video'),
    ('GET', r'/api/video/poster'),
    ('GET', r'/api/video/nginx-auth'),
    ('POST', r'/api/video/view'),
    ('GET', r'/api/video/[^/]+/views'),
    ('GET', r'/api/video/details/[^/]+'),
    ('GET', r'/api/videos/[^/]+/(game|tags)'),
    ('POST', r'/api/video/[^/]+/unlock'),
    ('GET', r'/api/image'),
    ('GET', r'/api/image/(thumbnail|original)'),
    ('POST', r'/api/image/view'),
    ('GET', r'/api/image/[^/]+/views'),
    ('GET', r'/api/game/assets/.+'),
    ('GET', r'/api/users/[^/]+/(avatar|banner)'),
    # Public upload endpoints, which the server's own settings still gate.
    ('POST', r'/api/upload/public'),
    ('POST', r'/api/uploadChunked/public'),
    ('POST', r'/api/upload/image/public'),
    ('GET', r'/api/upload-folders/public'),
    ('GET', r'/api/upload/image-folders/public'),
]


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
        if request.headers.get('Authorization', '').startswith('Bearer '):
            return None
        if _allowed(request.method, request.path):
            return None
        return Response(response='Sign in to continue.', status=401)
