import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowLeft, Hourglass, LogIn, MailCheck } from 'lucide-react'
import { api } from '../services/api'
import { LoadingSkeleton } from '../components/ds'
import { AuthLayout, FormAlert, takeFragmentToken } from '../components/auth'
import { JourneySteps } from './Register'

// Verification tokens are single-use: send each token exactly once even though React StrictMode runs effects twice.
const inflight = new Map()
const verifyOnce = (token) => {
  if (!inflight.has(token)) inflight.set(token, api('/auth/registration/verify', { method: 'POST', body: { token }, expect: 'object' }))
  return inflight.get(token)
}

export default function VerifyEmail() {
  const [token] = useState(takeFragmentToken)
  const [state, setState] = useState(token ? 'verifying' : 'invalid')
  const [result, setResult] = useState(null)
  useEffect(() => {
    if (!token) return
    verifyOnce(token)
      .then((r) => { setResult(r); setState('done') })
      .catch((e) => setState(e.status === 429 ? 'throttled' : 'invalid'))
  }, [token])
  const back = <Link to="/login" className="inline-flex items-center gap-1 text-accent hover:underline"><ArrowLeft size={13} />Back to sign in</Link>
  if (state === 'verifying') return <AuthLayout title="Verifying your e-mail…"><LoadingSkeleton rows={3} h={38} /></AuthLayout>
  if (state !== 'done') {
    return (
      <AuthLayout title="Verification failed" footer={back}>
        <FormAlert>{state === 'throttled' ? 'Too many attempts from your network. Wait a few minutes and open the link again.'
          : <>This verification link is invalid, has expired or was already used. If you already verified, just sign in. Otherwise try signing in — you can request a new link from there.</>}</FormAlert>
      </AuthLayout>
    )
  }
  const pending = result.status === 'pending_approval'
  return (
    <AuthLayout title={pending ? 'Awaiting approval' : 'E-mail verified'} footer={back}>
      <div className="space-y-4">
        <div className="flex items-start gap-3 rounded-lg border border-line bg-panel p-4 text-sm">
          {pending ? <Hourglass className="mt-0.5 shrink-0 text-warn" size={20} aria-hidden /> : <MailCheck className="mt-0.5 shrink-0 text-good" size={20} aria-hidden />}
          <p>{pending
            ? <>Your access request has been submitted. Your organization's administrator must approve your account before you can access NEXORA. <span className="text-muted">({result.organizations.join(', ')})</span></>
            : 'Your e-mail address is verified and your account is ready. Sign in to request access to your organisation.'}</p>
        </div>
        <JourneySteps current={pending ? 3 : 2} />
        <Link to="/login" className="btn btn-primary w-full justify-center py-2.5"><LogIn size={15} />{pending ? 'Sign in to follow your request' : 'Sign in to request access'}</Link>
      </div>
    </AuthLayout>
  )
}
