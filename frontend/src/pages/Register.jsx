import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { motion } from 'framer-motion'
import { ArrowLeft, Building2, Check, Clock, Link2, MailCheck, ShieldCheck, UserPlus, X } from 'lucide-react'
import { api } from '../services/api'
import { LoadingSkeleton } from '../components/ds'
import { Spinner } from '../components/ui'
import { AuthLayout, Field, FormAlert, PasswordChecklist, PasswordInput, inputCls, passwordChecks } from '../components/auth'

// Organisation access code from /request-access/<token> (or the older #org=<token> form). It is removed from the
// address bar and history immediately so it doesn't linger in screenshots, shared URLs or browser history.
let orgCache = null
function takeOrgCode(pathToken) {
  const m = /(?:^#|&)org=([^&]+)/.exec(window.location.hash || '')
  const found = pathToken || (m && decodeURIComponent(m[1]))
  if (found) { orgCache = found; window.history.replaceState(null, '', '/register') }
  return orgCache
}
export const codeFrom = (text) => {
  const m = /(?:request-access\/|org=)([A-Za-z0-9_-]+)/.exec(text || '')
  return (m ? m[1] : (text || '')).trim()
}

export function RoleCards({ roles, value, onChange }) {
  return (
    <fieldset>
      <legend className="mb-1.5 text-sm font-medium">Requested role</legend>
      <div className="grid gap-2">
        {roles.map((r) => (
          <motion.label key={r.value} whileTap={{ scale: 0.99 }} className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-sm transition-colors ${value === r.value ? 'border-accent bg-accent/5' : 'border-line hover:border-muted'}`}>
            <input type="radio" name="role" className="mt-1" checked={value === r.value} onChange={() => onChange(r.value)} />
            <span><span className="block font-medium">{r.label}</span><span className="block text-xs text-muted">{r.summary}</span></span>
          </motion.label>))}
      </div>
      <p className="mt-1.5 flex items-center gap-1 text-xs text-muted"><ShieldCheck size={12} aria-hidden />You can only request a role. An administrator approves it (possibly with a different role).</p>
    </fieldset>
  )
}

export function JourneySteps({ current }) {
  const steps = ['Create account', 'Verify e-mail', 'Request access', 'Administrator approval']
  return (
    <ol className="space-y-2">
      {steps.map((s, i) => (
        <li key={s} className="flex items-center gap-2.5 rounded-lg border border-line px-3 py-2.5 text-sm">
          {i < current ? <Check size={16} className="text-good" aria-hidden /> : i === current ? <Clock size={16} className="text-warn" aria-hidden /> : <span className="h-4 w-4 rounded-full border border-line" aria-hidden />}
          <span className={i <= current ? '' : 'text-muted'}>{s}{i === current ? ' — next' : ''}</span>
        </li>))}
    </ol>
  )
}

export default function Register() {
  const { token } = useParams()
  const [code, setCode] = useState(() => takeOrgCode(token))
  const [org, setOrg] = useState(null)
  const [checking, setChecking] = useState(!!code)
  const [linkOpen, setLinkOpen] = useState(false)
  const [manual, setManual] = useState('')
  const [form, setForm] = useState({ full_name: '', email: '', role: 'tenant_viewer' })
  const [pw, setPw] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [result, setResult] = useState(null)

  useEffect(() => {
    if (!code) { setOrg(null); return }
    setChecking(true); setError(null)
    api('/auth/registration/organization', { method: 'POST', body: { code }, expect: 'object' })
      .then((o) => { setOrg(o); setLinkOpen(false) })
      .catch((e) => { setCode(null); setError(e.status === 429 ? 'Too many attempts — wait a few minutes.' : 'That organisation access link is invalid or has expired. You can still create your account and request access after signing in.') })
      .finally(() => setChecking(false))
  }, [code])

  const checks = passwordChecks(pw, form.email.split('@')[0] || '', confirm)
  async function submit(e) {
    e.preventDefault()
    if (form.full_name.trim().length < 2) { setError('Enter your full name.'); return }
    if (!/^\S+@\S+\.\S+$/.test(form.email.trim())) { setError('Enter a valid work e-mail address.'); return }
    if (!checks.every((c) => c.ok)) { setError('Your password does not meet the requirements yet.'); return }
    setBusy(true); setError(null)
    try {
      const body = { full_name: form.full_name.trim(), email: form.email.trim(), password: pw, ...(org && { code, requested_role: form.role }) }
      setResult(await api('/auth/registration', { method: 'POST', expect: 'object', body }))
    } catch (err) {
      setError(err.status === 429 ? 'Too many sign-up attempts from your network. Try again later.'
        : err.status === 400 ? 'The organisation access link is no longer valid. Remove it to create your account without it.'
          : err.status === 422 ? err.message.replace(/^password policy: /, 'Password policy: ') : 'Your account could not be created. Try again.')
    } finally { setBusy(false) }
  }

  const back = <Link to="/login" className="inline-flex items-center gap-1 text-accent hover:underline"><ArrowLeft size={13} />Already have an account? Sign in</Link>
  if (checking) return <AuthLayout title="Checking your organisation link…"><LoadingSkeleton rows={4} h={38} /></AuthLayout>
  if (result) {
    return (
      <AuthLayout title="Check your inbox" footer={back}>
        <div className="space-y-4">
          <div className="flex items-start gap-3 rounded-lg border border-line bg-panel p-4 text-sm">
            <MailCheck className="mt-0.5 shrink-0 text-accent" size={20} aria-hidden />
            <p>We sent a verification link to <b>{form.email.trim()}</b>.{result.verification_email === 'sent' ? '' : ' (E-mail delivery is not configured on this NEXORA deployment, so the message is pending.)'} {org
              ? <>After you verify it, your request to join <b>{org.organization}</b> goes to its administrator for approval.</>
              : <>After you verify it, sign in and choose the organisation and role you need.</>}</p>
          </div>
          <JourneySteps current={1} />
          {result.dev_verification_url && (
            <div className="rounded-lg border border-dashed border-warn/50 p-3 text-xs">
              <div className="mb-1 font-medium text-warn">Demo mode only — no e-mail provider configured</div>
              <a className="break-all text-accent underline" href={result.dev_verification_url}>Open the verification link</a>
            </div>)}
        </div>
      </AuthLayout>
    )
  }
  return (
    <AuthLayout title="Create your account" subtitle={org ? 'Create your NEXORA account and request access to your organisation in one step.' : 'Create your NEXORA account. After verifying your e-mail you can request access to your organisation.'} footer={back}>
      {org ? (
        <div className="mb-5 flex items-center gap-3 rounded-lg border border-line bg-panel p-3.5">
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-accent/15 text-accent"><Building2 size={17} aria-hidden /></span>
          <div className="min-w-0 flex-1 text-sm"><div className="font-semibold">{org.organization}</div>
            <div className="text-xs text-muted">{org.allowed_domains.length ? `Work e-mail at ${org.allowed_domains.join(', ')}` : 'Requesting access with this sign-up'}</div></div>
          <button type="button" className="btn" aria-label="Remove organisation link" title="Remove link — create the account only" onClick={() => { setCode(null); orgCache = null }}><X size={13} /></button>
        </div>
      ) : (
        <div className="mb-5 rounded-lg border border-dashed border-line p-3 text-sm">
          {!linkOpen ? (
            <button type="button" className="inline-flex items-center gap-1.5 text-accent hover:underline" onClick={() => setLinkOpen(true)}><Link2 size={14} />Have an organisation access link? Request access now</button>
          ) : (
            <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); const c = codeFrom(manual); if (c.length >= 10) setCode(c); else setError('Paste the full organisation access link.') }}>
              <input aria-label="Organisation access link" value={manual} onChange={(e) => setManual(e.target.value)} className={inputCls} placeholder="https://…/register#org=…" spellCheck={false} />
              <button className="btn shrink-0">Use link</button>
            </form>)}
        </div>
      )}
      <form onSubmit={submit} className="space-y-4" noValidate>
        <FormAlert>{error}</FormAlert>
        <Field label="Full name" id="fullname"><input id="fullname" value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} autoComplete="name" maxLength={100} className={inputCls} /></Field>
        <Field label="Work e-mail" id="email"><input id="email" type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} autoComplete="email" spellCheck={false} autoCapitalize="none" className={inputCls} placeholder={org?.allowed_domains[0] ? `name@${org.allowed_domains[0]}` : 'name@company.com'} /></Field>
        {org && <RoleCards roles={org.roles} value={form.role} onChange={(role) => setForm({ ...form, role })} />}
        <Field label="Password" id="new-password"><PasswordInput id="new-password" value={pw} onChange={setPw} autoComplete="new-password" /></Field>
        <Field label="Confirm password" id="confirm-password"><PasswordInput id="confirm-password" value={confirm} onChange={setConfirm} autoComplete="new-password" /></Field>
        <PasswordChecklist checks={checks} />
        <button className="btn btn-primary w-full justify-center py-2.5" disabled={busy}>{busy ? <Spinner /> : <UserPlus size={15} />}{org ? 'Create account and request access' : 'Create account'}</button>
        <p className="text-xs text-muted">A new account has no access to any organisation until an administrator approves your request.</p>
      </form>
    </AuthLayout>
  )
}
