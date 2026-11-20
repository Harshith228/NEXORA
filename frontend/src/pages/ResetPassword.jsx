import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ArrowLeft, KeyRound } from 'lucide-react'
import { api } from '../services/api'
import { Spinner } from '../components/ui'
import { AuthLayout, Field, FormAlert, PasswordChecklist, PasswordInput, passwordChecks, takeFragmentToken } from '../components/auth'

export default function ResetPassword() {
  const nav = useNavigate()
  const [token] = useState(takeFragmentToken)
  const [pw, setPw] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const checks = passwordChecks(pw, '', confirm)
  const back = <Link to="/login" className="inline-flex items-center gap-1 text-accent hover:underline"><ArrowLeft size={13} />Back to sign in</Link>

  async function submit(e) {
    e.preventDefault()
    if (!checks.every((c) => c.ok)) { setError('Your new password does not meet the requirements yet.'); return }
    setBusy(true); setError(null)
    try {
      await api('/auth/password-reset/confirm', { method: 'POST', body: { token, new_password: pw } })
      nav('/login', { replace: true, state: { notice: 'Password updated. Sign in with your new password — other sessions were signed out.' } })
    } catch (err) {
      setError(err.status === 400 ? 'This reset link is invalid, expired or has already been used. Request a new one.'
        : err.status === 422 ? err.message.replace('password policy: ', 'Password policy: ') : 'The password could not be updated. Try again.')
    } finally { setBusy(false) }
  }

  if (!token) {
    return (
      <AuthLayout title="Reset link missing" footer={back}>
        <FormAlert>This page needs the single-use link from your reset email or administrator. <Link className="underline" to="/forgot-password">Request a new link</Link>.</FormAlert>
      </AuthLayout>
    )
  }
  return (
    <AuthLayout title="Choose a new password" subtitle="Setting a new password signs you out of every other session." footer={back}>
      <form onSubmit={submit} className="space-y-4" noValidate>
        <FormAlert>{error}</FormAlert>
        <Field label="New password" id="new-password">
          <PasswordInput id="new-password" value={pw} onChange={setPw} autoComplete="new-password" autoFocus />
        </Field>
        <Field label="Confirm new password" id="confirm-password">
          <PasswordInput id="confirm-password" value={confirm} onChange={setConfirm} autoComplete="new-password" />
        </Field>
        <PasswordChecklist checks={checks} />
        <button className="btn btn-primary w-full justify-center py-2.5" disabled={busy}>{busy ? <Spinner /> : <KeyRound size={15} />}Update password</button>
      </form>
    </AuthLayout>
  )
}
