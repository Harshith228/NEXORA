import { useEffect, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { KeyRound, LogIn, UserPlus } from 'lucide-react'
import { api, session, takeNotice } from '../services/api'
import { Spinner } from '../components/ui'
import { AuthLayout, Field, FormAlert, PasswordInput, homeFor, inputCls, safeNext } from '../components/auth'

const ERROR_TTL_MS = 12000

// Public messages never say whether an account exists. Account-specific reasons (403) are only returned by the
// server after the correct password was supplied, so showing them reveals nothing to a guesser.
export function loginError(err) {
  if (!err) return null
  if (err.status === 401) return 'Incorrect email address or password.'
  if (err.status === 403) {
    if (/not verified/.test(err.message)) return 'Verify your e-mail address before signing in. Check your inbox for the verification link.'
    if (/deactivated/.test(err.message)) return "Your account has been deactivated. Contact your organisation's administrator."
    if (/suspended/.test(err.message)) return "Your organisation's access to NEXORA is suspended. Contact your administrator."
    return 'Sign-in is not allowed for this account.'
  }
  if (err.status === 429) return 'Too many failed sign-in attempts. For your security, sign-in is paused — try again in a few minutes.'
  if (err.status === 422) return 'Enter your email address and password.'
  if (err.status === 0) return 'NEXORA is unreachable right now. Check your connection and try again.'
  return 'Sign-in failed. Please try again.'
}

export default function Login() {
  const nav = useNavigate()
  const location = useLocation()
  const [identifier, setIdentifier] = useState('')
  const [password, setPassword] = useState('')
  const [remember, setRemember] = useState(false)
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)
  const [cfg, setCfg] = useState(null)
  const [resent, setResent] = useState(null)
  // one-shot notices: route state (e.g. "password updated") or an expired session — never restored by a refresh
  const [notice, setNotice] = useState(() => (takeNotice() === 'session_expired' ? 'Your session expired. Please sign in again.' : location.state?.notice || null))

  useEffect(() => {
    if (location.state?.notice) window.history.replaceState({}, '')       // drop route state so F5 doesn't replay it
    api('/auth/config', { expect: 'object' }).then(setCfg).catch(() => setCfg(null))
  }, []) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {                                                    // errors fade out on their own
    if (!error) return undefined
    const id = setTimeout(() => setError(null), ERROR_TTL_MS)
    return () => clearTimeout(id)
  }, [error])

  const editIdentifier = (v) => { setIdentifier(v); setError(null); setResent(null) }
  const editPassword = (v) => { setPassword(v); if (error?.status !== 429) setError(null) }

  async function submit(e) {
    e.preventDefault()
    setNotice(null)
    if (!identifier.trim() || !password) { setError({ status: 422 }); return }
    setBusy(true); setError(null)
    try {
      const r = await api('/auth/login', { method: 'POST', body: { username: identifier.trim(), password, remember } })
      session.clear()
      session.set(r.token, r.user)
      nav(safeNext(location.state?.from) || homeFor(r.user), { replace: true })
    } catch (err) {
      setError(err)
      setPassword('')
    } finally { setBusy(false) }
  }
  async function resend() {
    try { setResent(await api('/auth/registration/resend', { method: 'POST', body: { email: identifier.trim() } })) } catch { setResent({}) }
  }

  const message = loginError(error)
  return (
    <AuthLayout title="Sign in" subtitle="Sign in with the e-mail address of your NEXORA account."
      footer={<div className="grid gap-2 sm:grid-cols-2">
        <Link to="/register" className="btn justify-center"><UserPlus size={14} />Create account</Link>
        <Link to="/request-access" className="btn justify-center"><KeyRound size={14} />Request access</Link>
      </div>}>
      <form onSubmit={submit} className="space-y-4" noValidate>
        {notice && <FormAlert tone="info">{notice}</FormAlert>}
        {message && (
          <FormAlert>
            {message}
            {error?.status === 403 && /not verified/.test(error.message) && (
              <span className="mt-1 block">
                <button type="button" className="underline" onClick={resend}>Send a new verification link</button>
                {resent && <span className="ml-1 opacity-80">— sent if the account still needs verification.</span>}
                {resent?.dev_verification_url && <a className="ml-1 underline" href={resent.dev_verification_url}>(demo: open link)</a>}
              </span>)}
          </FormAlert>)}
        <Field label="Email address" id="identifier">
          <input id="identifier" type="email" value={identifier} onChange={(e) => editIdentifier(e.target.value)} autoComplete="username" autoFocus
            inputMode="email" spellCheck={false} autoCapitalize="none" className={inputCls} placeholder="name@company.com" aria-invalid={error?.status === 401 || undefined} />
        </Field>
        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <label htmlFor="password" className="text-sm font-medium">Password</label>
            <Link to="/forgot-password" state={{ identifier }} className="text-xs text-accent hover:underline">Forgot password?</Link>
          </div>
          <PasswordInput id="password" value={password} onChange={editPassword} invalid={error?.status === 401} />
        </div>
        <label className="flex items-start gap-2 text-sm" title="Uses a rotating, HttpOnly cookie that you can revoke from Account & Security. Don't use on shared computers.">
          <input type="checkbox" className="mt-0.5" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
          <span>Keep me signed in on this device<span className="block text-xs text-muted">Up to 14 days. Leave unticked on shared computers.</span></span>
        </label>
        <button className="btn btn-primary w-full justify-center py-2.5" disabled={busy}>
          {busy ? <Spinner /> : <LogIn size={15} />} {busy ? 'Signing in…' : 'Sign in'}
        </button>
        {cfg?.demo_mode && (
          <p className="rounded-lg border border-dashed border-line px-3 py-2 text-xs text-muted">
            Demo environment — all organisations and telemetry are synthetic. Credentials are provided by the person running the demo.
          </p>
        )}
      </form>
    </AuthLayout>
  )
}
