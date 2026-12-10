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
