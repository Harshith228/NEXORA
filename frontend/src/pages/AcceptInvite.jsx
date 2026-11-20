import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ArrowLeft, Building2, UserPlus } from 'lucide-react'
import { api, session } from '../services/api'
import { LoadingSkeleton } from '../components/ds'
import { Spinner, fmtDateTime } from '../components/ui'
import { AuthLayout, Field, FormAlert, PasswordChecklist, PasswordInput, homeFor, inputCls, passwordChecks, takeFragmentToken } from '../components/auth'

const ROLE = { tenant_admin: 'Administrator', incident_responder: 'Incident responder', tenant_viewer: 'Viewer' }
const suggest = (email) => (email || '').split('@')[0].toLowerCase().replace(/[^a-z0-9._-]/g, '').replace(/^[^a-z0-9]+/, '').slice(0, 40)

export default function AcceptInvite() {
  const nav = useNavigate()
  const [token] = useState(takeFragmentToken)
  const [invite, setInvite] = useState(null)
  const [state, setState] = useState(token ? 'loading' : 'invalid')
  const [username, setUsername] = useState('')
  const [display, setDisplay] = useState('')
  const [pw, setPw] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  useEffect(() => {
    if (!token) return
    api('/auth/invitations/inspect', { method: 'POST', body: { token }, expect: 'object' })
      .then((i) => { setInvite(i); setUsername(suggest(i.email)); setDisplay(i.display_name || ''); setState('ready') })
      .catch((e) => { setState(e.status === 429 ? 'throttled' : 'invalid') })
  }, [token])

  const checks = passwordChecks(pw, username, confirm)
  const userOk = /^[a-z0-9][a-z0-9._-]{2,79}$/.test(username)

  async function submit(e) {
    e.preventDefault()
    if (!userOk) { setError('Usernames are 3–80 characters: lowercase letters, digits, dot, dash or underscore.'); return }
    if (!checks.every((c) => c.ok)) { setError('Your password does not meet the requirements yet.'); return }
    setBusy(true); setError(null)
    try {
      const r = await api('/auth/invitations/accept', { method: 'POST', body: { token, username, display_name: display, password: pw } })
      session.clear()
      session.set(r.token, r.user)
      nav(homeFor(r.user), { replace: true })
    } catch (err) {
      if (err.status === 400) setState('invalid')
      else setError(err.status === 409 || err.status === 422 ? err.message.replace(/^password policy: /, 'Password policy: ') : 'Your account could not be created. Try again.')
    } finally { setBusy(false) }
  }

  const back = <Link to="/login" className="inline-flex items-center gap-1 text-accent hover:underline"><ArrowLeft size={13} />Go to sign in</Link>
  if (state === 'loading') return <AuthLayout title="Checking your invitation…"><LoadingSkeleton rows={4} h={38} /></AuthLayout>
  if (state !== 'ready') {
    return (
      <AuthLayout title={state === 'throttled' ? 'Too many attempts' : 'Invitation unavailable'} footer={back}>
        <FormAlert>{state === 'throttled' ? 'Too many invitation checks from your network. Wait a few minutes and open the link again.'
          : 'This invitation link is invalid, has expired, was revoked or has already been used. Ask your administrator to send a new invitation.'}</FormAlert>
      </AuthLayout>
    )
  }
  return (
    <AuthLayout title="Create your account" subtitle="You've been invited to join an organisation on NEXORA." footer={back}>
      <div className="mb-5 flex items-start gap-3 rounded-lg border border-line bg-panel p-3.5">
        <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-accent/15 text-accent"><Building2 size={17} aria-hidden /></span>
        <div className="min-w-0 text-sm">
          <div className="font-semibold">{invite.tenant_name}</div>
          <div className="text-muted">{ROLE[invite.role] || invite.role} · invited by {invite.invited_by}</div>
          <div className="text-xs text-muted">Link expires {fmtDateTime(invite.expires_at)}</div>
        </div>
      </div>
      <form onSubmit={submit} className="space-y-4" noValidate>
        <FormAlert>{error}</FormAlert>
        <Field label="Email" id="email" hint="Set by your administrator.">
          <input id="email" value={invite.email} readOnly disabled className={inputCls} />
        </Field>
        <Field label="Full name" id="display">
          <input id="display" value={display} onChange={(e) => setDisplay(e.target.value)} autoComplete="name" className={inputCls} maxLength={100} />
        </Field>
        <Field label="Username" id="username" hint="You can sign in with this or your email address.">
          <input id="username" value={username} onChange={(e) => setUsername(e.target.value.toLowerCase())} autoComplete="username" spellCheck={false}
            autoCapitalize="none" className={`${inputCls} ${username && !userOk ? 'border-crit' : ''}`} maxLength={80} />
        </Field>
        <Field label="Password" id="new-password">
          <PasswordInput id="new-password" value={pw} onChange={setPw} autoComplete="new-password" />
        </Field>
        <Field label="Confirm password" id="confirm-password">
          <PasswordInput id="confirm-password" value={confirm} onChange={setConfirm} autoComplete="new-password" />
        </Field>
        <PasswordChecklist checks={checks} />
        <button className="btn btn-primary w-full justify-center py-2.5" disabled={busy}>{busy ? <Spinner /> : <UserPlus size={15} />}Create account and sign in</button>
      </form>
    </AuthLayout>
  )
}
