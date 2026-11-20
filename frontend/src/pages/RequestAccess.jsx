import { useEffect, useState } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import { AnimatePresence, motion } from 'framer-motion'
import { ArrowLeft, ArrowRight, Building2, CheckCircle2, Clock, Hourglass, Info, Link2, LogIn, LogOut, Radar, Send, UserPlus, XCircle } from 'lucide-react'
import { api, logout, refreshSession, session } from '../services/api'
import { usePoll } from '../hooks/usePoll'
import { LoadingSkeleton, Segmented } from '../components/ds'
import { useToast, ToastProvider } from '../components/Toast'
import { Card, ErrorBox, Spinner, ThemeToggle, fmtDateTime } from '../components/ui'
import { AuthLayout, FormAlert, homeFor, inputCls } from '../components/auth'
import { ROLE_LABEL } from '../components/admin'
import { RoleCards, codeFrom } from './Register'

const STATUS = {
  pending_email_verification: { label: 'Awaiting e-mail verification', Icon: Clock, cls: 'text-muted' },
  pending_approval: { label: 'Waiting for administrator approval', Icon: Hourglass, cls: 'text-warn' },
  info_requested: { label: 'Administrator needs more information', Icon: Info, cls: 'text-info' },
  approved: { label: 'Approved', Icon: CheckCircle2, cls: 'text-good' },
  rejected: { label: 'Not approved', Icon: XCircle, cls: 'text-crit' },
  cancelled: { label: 'Withdrawn', Icon: XCircle, cls: 'text-muted' },
}
const OPEN = ['pending_email_verification', 'pending_approval', 'info_requested']

function Inner() {
  const nav = useNavigate()
  const { push } = useToast()
  const user = session.user
  const mine = usePoll((signal) => api('/me/access-requests', { signal, expect: 'array' }), 10000)
  const orgs = usePoll((signal) => api('/me/organizations', { signal, expect: 'object' }), 60000)
  const meP = usePoll((signal) => api('/auth/me', { signal, expect: 'object' }), 10000)
  const [mode, setMode] = useState('list')
  const [orgId, setOrgId] = useState('')
  const [link, setLink] = useState('')
  const [role, setRole] = useState('tenant_viewer')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)

  // approved? the same account is now a member: refresh the cached profile and go to the role's home page
  useEffect(() => {
    if (meP.data && meP.data.role !== 'applicant') {
      session.set(session.token, meP.data)
      push({ title: 'Access approved', message: `Welcome — you're now ${ROLE_LABEL[meP.data.role]} in ${meP.data.tenant_name || 'your organisation'}.`, tone: 'success' })
      nav(homeFor(meP.data), { replace: true })
    }
  }, [meP.data, nav, push])
  useEffect(() => { if (!orgId && orgs.data?.organizations?.length) setOrgId(orgs.data.organizations[0].id) }, [orgs.data, orgId])

  async function submit(e) {
    e.preventDefault()
    setBusy(true); setErr(null)
    try {
      const body = mode === 'link' ? { code: codeFrom(link), requested_role: role } : { organization_id: orgId, requested_role: role }
      const r = await api('/me/access-requests', { method: 'POST', body, expect: 'object' })
      push({ title: 'Access requested', message: `${r.organization} — waiting for an administrator.`, tone: 'success' })
      setLink(''); mine.refresh()
    } catch (e2) {
      setErr(e2.status === 409 ? 'You already have an open request for that organisation.' : e2.status === 404 ? 'That organisation is not accepting requests.'
        : e2.status === 400 ? 'That access link is invalid or has expired.' : e2.message)
    } finally { setBusy(false) }
  }
  async function cancel(id) {
    try { await api(`/me/access-requests/${id}/cancel`, { method: 'POST' }); mine.refresh() } catch (e2) { push({ title: 'Could not withdraw', message: e2.message, tone: 'error' }) }
  }

  const requests = mine.data || []
  const openOrgs = new Set(requests.filter((r) => OPEN.includes(r.status)).map((r) => r.organization))
  const list = orgs.data?.organizations || []
  return (
    <div className="min-h-full">
      <header className="flex h-14 items-center gap-3 border-b border-line bg-sidebar/80 px-4 sm:px-6">
        <Radar className="text-accent" size={22} aria-hidden /><span className="text-sm font-bold tracking-[0.18em]">NEXORA</span>
        <span className="ml-auto hidden text-sm text-muted sm:inline">{user?.display_name} · {user?.email}</span>
        <ThemeToggle />
        <button className="btn" onClick={async () => { await logout(); nav('/login') }}><LogOut size={14} />Sign out</button>
      </header>
      <main className="mx-auto max-w-3xl space-y-4 p-4 sm:p-6">
        <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }}>
          <h1 className="text-2xl font-semibold">Welcome, {user?.display_name?.split(' ')[0] || 'there'}</h1>
          <p className="mt-1 text-sm text-muted">Your account is ready but not yet part of an organisation. Request access below — an administrator of that organisation approves it and decides your role. Until then you can't see any monitoring data.</p>
        </motion.div>

        <Card title="Your access requests" subtitle="Updates automatically">
          {mine.loading && !mine.data ? <Spinner /> : !requests.length ? <p className="text-sm text-muted">No requests yet.</p> : (
            <ul className="space-y-2">
              <AnimatePresence initial={false}>
                {requests.map((r) => {
                  const s = STATUS[r.status] || STATUS.pending_approval
                  return (
                    <motion.li key={r.id} layout initial={{ opacity: 0, y: -4 }} animate={{ opacity: 1, y: 0 }} className="rounded-lg border border-line p-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <Building2 size={15} className="text-muted" aria-hidden /><b className="text-sm">{r.organization}</b>
                        <span className="chip">{ROLE_LABEL[r.requested_role]}</span>
                        <span className={`ml-auto flex items-center gap-1 text-xs font-medium ${s.cls}`}><s.Icon size={13} aria-hidden />{s.label}</span>
                      </div>
                      <div className="mt-1 text-xs text-muted">Requested {fmtDateTime(r.created_at)}{r.decided_at ? ` · decided ${fmtDateTime(r.decided_at)}` : ''}{r.approved_role && r.approved_role !== r.requested_role ? ` · granted ${ROLE_LABEL[r.approved_role]}` : ''}</div>
                      {r.info_message && r.status === 'info_requested' && <div className="mt-2 rounded-md bg-info/10 p-2 text-xs"><b>Message from the administrator:</b> {r.info_message}<div className="text-muted">Reply through your organisation's usual channel.</div></div>}
                      {r.rejection_reason && <div className="mt-2 text-xs text-muted">Reason: {r.rejection_reason}</div>}
                      {OPEN.includes(r.status) && <button className="mt-2 text-xs text-muted hover:text-crit hover:underline" onClick={() => cancel(r.id)}>Withdraw request</button>}
                    </motion.li>)
                })}
              </AnimatePresence>
            </ul>)}
        </Card>

        <Card title="Request access to an organisation">
          <form onSubmit={submit} className="space-y-4">
            <Segmented value={mode} onChange={setMode} label="How" options={[{ value: 'list', label: 'Choose organisation' }, { value: 'link', label: 'Use access link' }]} />
            {mode === 'list' ? (
              list.length ? (
                <label className="block text-sm">Organisation
                  <select className={`${inputCls} mt-1`} value={orgId} onChange={(e) => setOrgId(e.target.value)}>
                    {list.map((o) => <option key={o.id} value={o.id} disabled={openOrgs.has(o.name)}>{o.name}{openOrgs.has(o.name) ? ' (request open)' : ''}</option>)}
                  </select>
                </label>
              ) : <FormAlert tone="info">No organisation is listed for self-service requests. Ask your organisation's administrator for an access link, then choose "Use access link".</FormAlert>
            ) : (
              <label className="block text-sm">Organisation access link
                <input className={`${inputCls} mt-1`} value={link} onChange={(e) => setLink(e.target.value)} placeholder="https://…/register#org=…" spellCheck={false} />
              </label>)}
            {orgs.data && <RoleCards roles={orgs.data.roles} value={role} onChange={setRole} />}
            <ErrorBox error={err ? { message: err } : null} />
            <button className="btn btn-primary" disabled={busy || (mode === 'list' ? !orgId || openOrgs.has(list.find((o) => o.id === orgId)?.name) : codeFrom(link).length < 10)}>
              {busy ? <Spinner /> : <Send size={14} />}Request access</button>
          </form>
        </Card>
      </main>
    </div>
  )
}

// Public explainer for people who are not signed in: organisations are never listed to anonymous visitors.
function HowToGetAccess() {
  const nav = useNavigate()
  const [link, setLink] = useState('')
  const [err, setErr] = useState(null)
  function open(e) {
    e.preventDefault()
    const c = codeFrom(link)
    if (c.length < 10) { setErr('Paste the complete access link your administrator sent you.'); return }
    nav(`/request-access/${encodeURIComponent(c)}`)
  }
  const steps = [
    { Icon: Link2, title: 'Use the access link from your organisation', text: 'Your NEXORA administrator can send you an organisation access link. Opening it shows your organisation and lets you request a role.' },
    { Icon: UserPlus, title: 'Or create an account first', text: 'Sign up with your work e-mail and verify it. After signing in you can choose your organisation (if it accepts requests) and request a role.' },
    { Icon: Hourglass, title: 'An administrator approves', text: "Every request is reviewed. The administrator decides your final role; until then you can't see any monitoring data." },
  ]
  return (
    <AuthLayout title="Request access" subtitle="How to get access to your organisation on NEXORA."
      footer={<Link to="/login" className="inline-flex items-center gap-1 text-accent hover:underline"><ArrowLeft size={13} />Back to sign in</Link>}>
      <ol className="space-y-3">
        {steps.map(({ Icon, title, text }, i) => (
          <li key={title} className="flex gap-3 rounded-lg border border-line p-3">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-accent/15 text-accent"><Icon size={16} aria-hidden /></span>
            <span><span className="block text-sm font-medium">{i + 1}. {title}</span><span className="block text-xs text-muted">{text}</span></span>
          </li>))}
      </ol>
      <form onSubmit={open} className="mt-5 space-y-2" noValidate>
        <label htmlFor="access-link" className="block text-sm font-medium">Have an access link?</label>
        <div className="flex gap-2">
          <input id="access-link" value={link} onChange={(e) => { setLink(e.target.value); setErr(null) }} className={inputCls} placeholder="https://…/request-access/…" spellCheck={false} />
          <button className="btn btn-primary shrink-0"><ArrowRight size={14} />Open</button>
        </div>
        {err && <FormAlert>{err}</FormAlert>}
      </form>
      <div className="mt-5 grid gap-2 sm:grid-cols-2">
        <Link to="/register" className="btn justify-center"><UserPlus size={14} />Create account</Link>
        <Link to="/login" className="btn justify-center"><LogIn size={14} />Sign in</Link>
      </div>
      <p className="mt-4 text-xs text-muted">For privacy, NEXORA never lists customer organisations publicly.</p>
    </AuthLayout>
  )
}

export default function RequestAccess() {
  const [state, setState] = useState(session.token ? 'ready' : 'checking')
  useEffect(() => { if (state === 'checking') refreshSession().then((ok) => setState(ok ? 'ready' : 'anonymous')) }, [state])
  if (state === 'checking') return <div className="p-6"><LoadingSkeleton rows={5} h={36} /></div>
  if (state === 'anonymous') return <HowToGetAccess />
  if (session.user?.role !== 'applicant') return <Navigate to={homeFor(session.user)} replace />
  return <ToastProvider><Inner /></ToastProvider>
}
