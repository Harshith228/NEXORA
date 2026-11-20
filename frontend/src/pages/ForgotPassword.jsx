import { useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { ArrowLeft, MailCheck, Send } from 'lucide-react'
import { api } from '../services/api'
import { Spinner } from '../components/ui'
import { AuthLayout, Field, FormAlert, inputCls } from '../components/auth'

export default function ForgotPassword() {
  const location = useLocation()
  const [identifier, setIdentifier] = useState(location.state?.identifier || '')
  const [cfg, setCfg] = useState(null)
  const [done, setDone] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  useEffect(() => { api('/auth/config', { expect: 'object' }).then(setCfg).catch(() => setCfg(null)) }, [])

  async function submit(e) {
    e.preventDefault()
    if (!identifier.trim()) { setError('Enter your email address.'); return }
    setBusy(true); setError(null)
    try {
      await api('/auth/password-reset/request', { method: 'POST', body: { identifier: identifier.trim() } })
      setDone(true)
    } catch (err) {
      setError(err.status === 0 ? 'NEXORA is unreachable right now. Try again shortly.' : 'The request could not be submitted. Try again.')
    } finally { setBusy(false) }
  }

  const back = <Link to="/login" className="inline-flex items-center gap-1 text-accent hover:underline"><ArrowLeft size={13} />Back to sign in</Link>
  if (done) {
    return (
      <AuthLayout title="Check your inbox" footer={back}>
        <div className="flex items-start gap-3 rounded-lg border border-line bg-panel p-4 text-sm">
          <MailCheck className="mt-0.5 shrink-0 text-good" size={20} aria-hidden />
          {cfg?.password_reset === 'email'
            ? <p>If an account matches <b>{identifier}</b>, we've sent a single-use reset link to its email address. The link expires shortly — check your spam folder if it doesn't arrive.</p>
            : <p>Your request has been recorded. Email delivery isn't configured for this NEXORA deployment, so your organisation's administrator will issue you a single-use reset link.</p>}
        </div>
      </AuthLayout>
    )
  }
  return (
    <AuthLayout title="Reset your password" subtitle="Enter the email address for your account." footer={back}>
      <form onSubmit={submit} className="space-y-4" noValidate>
        <FormAlert>{error}</FormAlert>
        <Field label="Email address" id="identifier">
          <input id="identifier" type="email" value={identifier} onChange={(e) => setIdentifier(e.target.value)} autoComplete="username" autoFocus
            spellCheck={false} autoCapitalize="none" className={inputCls} placeholder="name@company.com" />
        </Field>
        <button className="btn btn-primary w-full justify-center py-2.5" disabled={busy}>{busy ? <Spinner /> : <Send size={15} />}Send reset instructions</button>
        <p className="text-xs text-muted">For your security we show the same confirmation whether or not an account exists.</p>
      </form>
    </AuthLayout>
  )
}
