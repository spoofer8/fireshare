// Run with: node --test src/common/loginMode.test.mjs
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { loginMode, localRequested } from './loginMode.mjs'

test('with Casdoor on, the normal login view redirects to Casdoor', () => {
  assert.equal(loginMode({ oidcEnabled: true, localRequested: false }), 'redirect')
})

test('?local=1 shows the local form even when Casdoor is on', () => {
  assert.equal(loginMode({ oidcEnabled: true, localRequested: true }), 'local')
  assert.equal(localRequested('?local=1'), true)
  assert.equal(localRequested('?local=0'), false)
  assert.equal(localRequested(''), false)
})

test('without Casdoor, or when the status check failed, the local form shows', () => {
  assert.equal(loginMode({ oidcEnabled: false, localRequested: false }), 'local')
  assert.equal(loginMode({ oidcEnabled: undefined, localRequested: false }), 'local')
})

import { needsSignIn } from './loginMode.mjs'

test('logged-out visitors are sent to Casdoor for every page except the public ones', () => {
  const out = { oidcEnabled: true, authenticated: false }
  for (const path of ['/', '/home', '/videos', '/folders', '/games/3', '/profile/bob', '/settings']) {
    assert.equal(needsSignIn({ ...out, path }), true, path)
  }
});

test('only the sign-in and invite pages stay open while logged out; share links need a session', () => {
  const out = { oidcEnabled: true, authenticated: false }
  assert.equal(needsSignIn({ ...out, path: '/watch/9cf26baa90111bd9a2696557f8049554' }), true)
  assert.equal(needsSignIn({ ...out, path: '/image/abc' }), true)
  for (const path of ['/login', '/setup-password']) {
    assert.equal(needsSignIn({ ...out, path }), false, path)
  }
});

test('signed-in users and deployments without Casdoor are never sent to Casdoor', () => {
  assert.equal(needsSignIn({ oidcEnabled: true, authenticated: true, path: '/home' }), false);
  assert.equal(needsSignIn({ oidcEnabled: false, authenticated: false, path: '/home' }), false);
});

import { oidcLoginHref } from './loginMode.mjs'

test('the sign-in link returns the browser to the page it came from', () => {
  assert.equal(
    oidcLoginHref('https://clips.umair.cloud', '/watch/abc?t=5'),
    'https://clips.umair.cloud/api/oidc/login?next=%2Fwatch%2Fabc%3Ft%3D5',
  )
})
