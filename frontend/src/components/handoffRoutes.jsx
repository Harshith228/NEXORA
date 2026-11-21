import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { Radar } from 'lucide-react'
import { markSessionExpired, refreshSession, session } from '../services/api'
import { completeLogin, startLogin } from '../services/handoff'
import { ONBOARD_URL } from '../services/appContext'
import { LoadingSkeleton } from './ds'

function Centered({ children }) {
  return (
    <div className="flex min-h-full items-center justify-center p-6">
      <div className="card w-full max-w-sm p-6 text-center">
        <Radar className="mx-auto text-accent" size={26} aria-hidden />
        <div className="mt-3 text-sm">{children}</div>
      </div>
    </div>
  )
}

/** /login and /auth/start: hand over to the unified onboarding site (sign-in happens only there). */
export function StartLogin() {
  const location = useLocation()
  useEffect(() => { startLogin(location.state?.from || new URLSearchParams(location.search).get('next') || '/') }, [location])
  return <Centered>Redirecting to NEXORA sign-in…</Centered>
}

/** /auth/callback: exchange the one-time code for this application's own session. */
export function AuthCallback() {
  const nav = useNavigate()
  const ran = useRef(false)
  const [error, setError] = useState(null)
  useEffect(() => {
    if (ran.current) return            // codes are single-use: exchange once even under StrictMode
    ran.current = true
    completeLogin().then((next) => nav(next, { replace: true })).catch((e) => setError(e.message))
  }, [nav])
  if (!error) return <Centered>Completing sign-in…</Centered>
  return (
    <Centered>
      <p className="text-crit" role="alert">{error}</p>
      <button className="btn btn-primary mt-4 w-full justify-center" onClick={() => startLogin('/')}>Sign in again</button>
    </Centered>
  )
}

/** Account pages (registration, invitations, reset…) live on the onboarding site: forward, keeping #fragments. */
export function ToOnboard() {
  useEffect(() => {
    window.location.replace(`${ONBOARD_URL}${window.location.pathname}${window.location.search}${window.location.hash}`)
  }, [])
  return <Centered>Opening NEXORA onboarding…</Centered>
}

/** Guard: restore this application's session from its refresh cookie, otherwise start the onboarding handoff. */
export function RequireSession({ children }) {
  const location = useLocation()
  const [state, setState] = useState(session.token ? 'ok' : 'checking')
  useEffect(() => {
    if (state !== 'checking') return
    const hadUser = !!session.user        // read BEFORE awaiting: a second (StrictMode) run must not see it cleared
    refreshSession().then((ok) => {
      const hadSession = !ok && hadUser
      if (hadSession) { session.clear(); markSessionExpired() }
      setState(ok ? 'ok' : hadSession ? 'expired' : 'anonymous')
    })
  }, [state])
  useEffect(() => {
    if (state === 'anonymous' || state === 'expired') startLogin(location.pathname + location.search, { expired: state === 'expired' })
  }, [state, location])
  if (state === 'ok') return children
  return <div className="p-6"><LoadingSkeleton rows={6} h={36} /></div>
}
