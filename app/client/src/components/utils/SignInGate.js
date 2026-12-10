import React from 'react'
import { useLocation } from 'react-router-dom'
import { AuthService } from '../../services'
import { getUrl } from '../../common/utils'
import { needsSignIn, oidcLoginHref } from '../../common/loginMode.mjs'

// With Casdoor on, a logged-out visitor is sent straight to Casdoor from any page
// except the public ones (see needsSignIn). Off, it does nothing.
export default function SignInGate({ children }) {
  const { pathname, search } = useLocation()
  const [state, setState] = React.useState('checking')

  React.useEffect(() => {
    let cancelled = false
    setState('checking')
    Promise.all([AuthService.isLoggedIn(), AuthService.oidcStatus()])
      .then(([me, oidc]) => {
        if (cancelled) return
        const authenticated = typeof me.data === 'object' ? me.data.authenticated : me.data
        const send = needsSignIn({ oidcEnabled: !!oidc.data?.enabled, authenticated, path: pathname })
        setState(send ? 'redirect' : 'ok')
      })
      .catch(() => {
        if (!cancelled) setState('ok')
      })
    return () => {
      cancelled = true
    }
  }, [pathname])

  React.useEffect(() => {
    if (state === 'redirect') window.location.replace(oidcLoginHref(getUrl(), pathname + search))
  }, [state, pathname, search])

  return state === 'ok' ? children : null
}
