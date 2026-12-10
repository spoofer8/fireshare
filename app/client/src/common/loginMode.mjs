// Which sign-in view the login route shows. With Casdoor on, the normal view sends the
// browser straight to Casdoor. ?local=1 keeps the local form (the break-glass admin) reachable.
// If the status check failed, the local form shows, so nobody is locked out.
export function loginMode({ oidcEnabled, localRequested }) {
  if (localRequested || !oidcEnabled) return 'local'
  return 'redirect'
}

export function localRequested(search) {
  return new URLSearchParams(search).get('local') === '1'
}

// Pages anyone may open without signing in: the sign-in form, the invite setup page,
// and share links (one video or one image by id).
const PUBLIC_PATHS = [/^\/login$/, /^\/setup-password$/, /^\/watch\/[^/]+$/, /^\/image\/[^/]+$/]

// With Casdoor on, a page other than a public one needs a signed-in user.
export function needsSignIn({ oidcEnabled, authenticated, path }) {
  return Boolean(oidcEnabled) && !authenticated && !PUBLIC_PATHS.some((re) => re.test(path))
}
