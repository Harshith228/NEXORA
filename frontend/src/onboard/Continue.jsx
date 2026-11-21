import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { motion } from 'framer-motion'
import { ArrowRight, Building2, LogOut, Radar, ServerCog } from 'lucide-react'
import { api, logout, refreshSession, session } from '../services/api'
import { LoadingSkeleton } from '../components/ds'
import { AuthLayout, FormAlert } from '../components/auth'

const PENDING = 'nexora.onboard.pending'
const ICONS = { app: Radar, collector: ServerCog }
const BLURB = {
  app: 'Central SaaS Orchestrator — fleet, infrastructure, AIOps, incidents, alerts, users and audit.',
  collector: 'Collector management — onboard and enroll collectors, see their health and the local egress proof.',
}

/** Remember an application's authorization request (from the query string) across the sign-in step. */
function capturePending() {
  const q = new URLSearchParams(window.location.search)
  if (q.get('app') && q.get('redirect_uri') && q.get('code_challenge')) {
    const req = { app: q.get('app'), redirect_uri: q.get('redirect_uri'), state: q.get('state') || '',
      code_challenge: q.get('code_challenge'), code_challenge_method: q.get('code_challenge_method') || 'S256',
      notice: q.get('notice') === 'expired' ? 'expired' : undefined }
    try { sessionStorage.setItem(PENDING, JSON.stringify(req)) } catch { /* ignore */ }
    window.history.replaceState(null, '', '/continue')
    return req
  }
  try { return JSON.parse(sessionStorage.getItem(PENDING) || 'null') } catch { return null }
}

export default function Continue() {
  const nav = useNavigate()
  const [state, setState] = useState('checking')
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    let cancelled = false
    ;(async () => {
      const pending = capturePending()
      const ok = session.token ? true : await refreshSession()
      if (cancelled) return
      if (!ok) {
        const notice = pending?.notice === 'expired' ? 'Your session expired. Please sign in again.' : undefined
        if (pending?.notice) {               // one-time: the notice is not replayed after this sign-in
          try { sessionStorage.setItem(PENDING, JSON.stringify({ ...pending, notice: undefined })) } catch { /* ignore */ }
        }
        nav('/login', { replace: true, state: { from: '/continue', notice } }); return
      }
      try {
        if (pending) {
          try { sessionStorage.removeItem(PENDING) } catch { /* ignore */ }
          const { notice: _n, ...authReq } = pending                // UI-only field, never sent to the server
          const r = await api('/identity/authorize', { method: 'POST', body: authReq, expect: 'object' })
          window.location.assign(r.redirect)                      // back to the app with a one-time code
          return
        }
        const d = await api('/identity/destinations', { expect: 'object' })
        if (d.applicant) { nav('/request-access', { replace: true }); return }
        if ((d.destinations || []).length === 1) {               // exactly one authorised application: go straight there
          window.location.assign(`${d.destinations[0].url}/auth/start`)
          return
        }
        setData(d); setState('choose')
      } catch (e) {
        setError(e.status === 403 ? 'Your account is not authorised for that application. Choose one of the applications below.'
          : e.status === 400 ? 'That application link is not allowed. Choose one of the applications below.' : 'Something went wrong. Please try again.')
        let d = null
        try { d = await api('/identity/destinations', { expect: 'object' }) } catch { /* ignore */ }
        if (d?.applicant) { nav('/request-access', { replace: true }); return }   // no organisation yet
        setData(d)
        setState('choose')
      }
    })()
    return () => { cancelled = true }
  }, [nav])

  if (state === 'checking') return <AuthLayout title="Signing you in…"><LoadingSkeleton rows={3} h={40} /></AuthLayout>
  const dests = data?.destinations || []
  return (
    <AuthLayout title={`Welcome${data?.user?.display_name ? `, ${data.user.display_name.split(' ')[0]}` : ''}`}
      subtitle={data?.user?.organization ? `${data.user.organization} · choose where to go` : 'Choose where to go'}
      footer={<button className="inline-flex items-center gap-1 text-accent hover:underline" onClick={async () => { await logout(); nav('/login', { replace: true }) }}><LogOut size={13} />Sign out</button>}>
      {error && <div className="mb-4"><FormAlert>{error}</FormAlert></div>}
      {!dests.length ? (
        <FormAlert tone="info">Your account has no application access yet. <Link className="underline" to="/request-access">Request access</Link> to your organisation.</FormAlert>
      ) : (
        <div className="grid gap-3">
          {dests.map((d, i) => {
            const Icon = ICONS[d.app] || Building2
            return (
              <motion.a key={d.app} href={`${d.url}/auth/start`} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: i * 0.06 }}
                className="card card-hover flex items-center gap-3 p-4">
                <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-accent/15 text-accent"><Icon size={20} aria-hidden /></span>
                <span className="min-w-0 flex-1"><span className="block font-semibold">{d.name}</span><span className="block text-xs text-muted">{BLURB[d.app]}</span></span>
                <ArrowRight size={16} className="text-muted" aria-hidden />
              </motion.a>
            )
          })}
        </div>
      )}
      <p className="mt-4 text-xs text-muted">Access is decided by your role and organisation membership on the server — never by your e-mail address.</p>
    </AuthLayout>
  )
}
