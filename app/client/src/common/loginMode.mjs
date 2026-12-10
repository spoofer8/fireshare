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
