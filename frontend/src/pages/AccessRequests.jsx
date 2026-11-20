import { useMemo, useState } from 'react'
import { Check, Clock, Copy, Filter, Link2, Mail, MailQuestion, Plus, ShieldCheck, UserCheck, UserX, X } from 'lucide-react'
import { api, session } from '../services/api'
import { usePoll } from '../hooks/usePoll'
import DataTable from '../components/DataTable'
import { Drawer, EmptyState, KV, MetricCard, Modal, PageHeader, RefreshButton, Reveal, SearchInput, Segmented, Tabs } from '../components/ds'
import { useToast } from '../components/Toast'
import { Card, ErrorBox, Spinner, fmtDateTime } from '../components/ui'
import { CopyField, OneTimeNotice, ROLE_LABEL, StateChip, TENANT_ROLES } from '../components/admin'

const STATUS_LABEL = { pending_email_verification: 'awaiting e-mail', pending_approval: 'pending approval', info_requested: 'info requested', approved: 'approved', rejected: 'rejected', cancelled: 'cancelled' }
const STATUS_CLS = { pending_email_verification: 'bg-panel-2 text-muted', pending_approval: 'bg-warn/15 text-warn', info_requested: 'bg-info/15 text-info', approved: 'bg-good/15 text-good', rejected: 'bg-crit/15 text-crit', cancelled: 'bg-panel-2 text-muted' }
const VERIF_CLS = { verified: 'text-good', pending: 'text-muted', expired: 'text-crit' }
const NOTIFY = { sent: 'Applicant notified by e-mail.', pending: 'E-mail not configured — applicant notification is pending.', failed: 'E-mail delivery failed — contact the applicant directly.', skipped: 'Applicant not notified (address never verified).' }

const Status = ({ s }) => <span className={`chip ${STATUS_CLS[s] || ''}`}>{STATUS_LABEL[s] || s}</span>

export default function AccessRequests() {
  const { push } = useToast()
  const perms = session.user?.permissions || []
  const can = perms.includes('access_requests:review')
  const isOperator = session.user?.role === 'platform_operator'
  const [tab, setTab] = useState('open')
  const [scope, setScope] = useState('tenant')
  const [q, setQ] = useState('')
  const [sel, setSel] = useState(null)
  const [action, setAction] = useState(null)       // { kind: approve|reject|info, row }
  const [role, setRole] = useState('tenant_viewer')
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const [linkOpen, setLinkOpen] = useState(false)
  const [linkFilter, setLinkFilter] = useState(null)
  const qs = `scope=${scope}${tab === 'all' ? '' : `&status=${tab}`}${linkFilter ? `&link=${encodeURIComponent(linkFilter)}` : ''}`
  const reqs = usePoll((signal) => (can ? api(`/admin/access-requests?${qs}`, { signal, expect: 'array' }) : Promise.resolve([])), 8000, [qs])
  const summary = usePoll((signal) => (can ? api(`/admin/access-requests/summary?scope=${scope}`, { signal, expect: 'object' }) : Promise.resolve(null)), 8000, [scope])
  const links = usePoll((signal) => (can ? api('/admin/registration-links', { signal, expect: 'array' }) : Promise.resolve([])), 15000)
  const regSettings = usePoll((signal) => (can ? api('/admin/registration-settings', { signal, expect: 'object' }) : Promise.resolve(null)), 30000)
  async function setDiscoverable(v) {
    try { await api('/admin/registration-settings', { method: 'PUT', body: { discoverable: v } }); regSettings.refresh()
      push({ title: v ? 'Listed for access requests' : 'Hidden from access requests', message: v ? 'Signed-in applicants can choose this organisation.' : 'Only people with an access link can request access.', tone: 'success' })
    } catch (e) { push({ title: 'Could not change setting', message: e.message, tone: 'error' }) }
  }
  const rows = useMemo(() => (reqs.data || []).filter((r) => !q || `${r.full_name} ${r.email} ${r.organization} ${r.requested_role}`.toLowerCase().includes(q.toLowerCase())), [reqs.data, q])
  if (!can) return <div><PageHeader title="Access Requests" /><EmptyState title="Administrators only" Icon={ShieldCheck}>Access requests are reviewed by your organisation's administrators.</EmptyState></div>
  const c = summary.data?.counts || {}

  function open(kind, row) { setErr(null); setText(''); setRole(row.requested_role); setAction({ kind, row }) }
  async function decide() {
    const { kind, row } = action
    setBusy(true); setErr(null)
    try {
      const path = { approve: 'approve', reject: 'reject', info: 'request-info' }[kind]
      const body = kind === 'approve' ? { role } : kind === 'reject' ? { reason: text } : { message: text }
      const r = await api(`/admin/access-requests/${row.id}/${path}`, { method: 'POST', body, expect: 'object', tenantOverride: isOperator ? row.tenant_id : undefined })
      push({ title: { approve: `Approved as ${ROLE_LABEL[role]}`, reject: 'Request rejected', info: 'Information requested' }[kind], message: `${row.full_name} — ${NOTIFY[r.applicant_notification] || ''}`, tone: 'success' })
      setAction(null); setSel(null); reqs.refresh(); summary.refresh()
    } catch (e) { setErr(e) } finally { setBusy(false) }
  }

  const actions = (r) => ['pending_approval', 'info_requested'].includes(r.status) ? (
    <div className="flex justify-end gap-1">
      <button className="btn" title="Approve" aria-label={`Approve ${r.email}`} onClick={(e) => { e.stopPropagation(); open('approve', r) }}><UserCheck size={13} className="text-good" /></button>
      <button className="btn" title="Request more information" aria-label={`Request information from ${r.email}`} onClick={(e) => { e.stopPropagation(); open('info', r) }}><MailQuestion size={13} /></button>
      <button className="btn" title="Reject" aria-label={`Reject ${r.email}`} onClick={(e) => { e.stopPropagation(); open('reject', r) }}><UserX size={13} className="text-crit" /></button>
    </div>) : r.status === 'pending_email_verification' ? (
    <div className="flex justify-end"><button className="btn" title="Reject" aria-label={`Reject ${r.email}`} onClick={(e) => { e.stopPropagation(); open('reject', r) }}><X size={13} /></button></div>) : null

  return (
    <div className="space-y-4">
      <PageHeader title="Access Requests"
        description="People with a NEXORA account who asked to join this organisation. They see no data until an administrator approves them — you decide the final role."
        actions={<>{isOperator && <Segmented value={scope} onChange={setScope} label="Scope" options={[{ value: 'tenant', label: 'Selected organisation' }, { value: 'all', label: 'All organisations' }]} />}
          <RefreshButton onClick={() => { reqs.refresh(); summary.refresh() }} loading={reqs.loading} />
          <button className="btn btn-primary" onClick={() => setLinkOpen(true)}><Link2 size={14} />Access links</button></>} />
      <Reveal className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <MetricCard label="Awaiting review" value={summary.data?.awaiting_review} Icon={Clock} tone={summary.data?.awaiting_review ? 'warn' : undefined} onClick={() => setTab('open')} />
        <MetricCard label="Awaiting e-mail verification" value={c.pending_email_verification || 0} Icon={MailQuestion} />
        <MetricCard label="Approved" value={c.approved || 0} Icon={Check} tone="ok" onClick={() => setTab('approved')} />
        <MetricCard label="Rejected" value={c.rejected || 0} Icon={X} onClick={() => setTab('rejected')} />
      </Reveal>
      {regSettings.data && (
        <Card>
          <label className="flex cursor-pointer items-start gap-3 text-sm">
            <input type="checkbox" className="mt-1" checked={regSettings.data.discoverable} onChange={(e) => setDiscoverable(e.target.checked)} disabled={!regSettings.data.has_active_admin} />
            <span><b>List this organisation for access requests</b>
              <span className="block text-xs text-muted">Signed-in people with a verified NEXORA account can pick it and request a role (never shown to anonymous visitors). Turn off to accept requests only through access links. Every request still needs approval.</span></span>
          </label>
        </Card>)}
      <Card>
        <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
          <Tabs value={tab} onChange={setTab} tabs={[{ value: 'open', label: 'Pending', count: (c.pending_approval || 0) + (c.info_requested || 0) + (c.pending_email_verification || 0) }, { value: 'approved', label: 'Approved' }, { value: 'rejected', label: 'Rejected' }, { value: 'all', label: 'All' }]} />
          <div className="flex flex-wrap items-center gap-2">
            {linkFilter && <button className="chip ring-1 ring-accent" onClick={() => setLinkFilter(null)} aria-label="Clear link filter"><Filter size={11} />via {linkFilter}<X size={11} /></button>}
            <SearchInput value={q} onChange={setQ} placeholder="Search applicant, e-mail, role…" label="Search" />
          </div>
        </div>
        <DataTable rows={rows} loading={reqs.loading} error={reqs.error} onRetry={reqs.refresh} rowKey={(r) => r.id} onRowClick={(r) => setSel(r)}
          empty={tab === 'open' ? 'No pending requests. Share an access link to let people request access.' : 'No requests'}
          columns={[
            { key: 'full_name', header: 'Applicant', render: (r) => <div><div className="font-medium">{r.full_name}</div><div className="text-[11px] text-muted">{r.email}</div></div> },
            ...(scope === 'all' ? [{ key: 'organization', header: 'Organization' }] : []),
            { key: 'requested_role', header: 'Requested role', render: (r) => <div><span className="chip">{ROLE_LABEL[r.requested_role]}</span>{r.approved_role && r.approved_role !== r.requested_role && <div className="mt-0.5 text-[11px] text-muted">granted: {ROLE_LABEL[r.approved_role]}</div>}</div> },
            { key: 'created_at', header: 'Requested', render: (r) => <span className="mono text-xs">{fmtDateTime(r.created_at)}</span> },
            { key: 'email_verification', header: 'E-mail', render: (r) => <span className={`text-xs font-medium ${VERIF_CLS[r.email_verification]}`}>{r.email_verification}</span> },
            { key: 'status', header: 'Status', render: (r) => <Status s={r.status} /> },
            { key: 'actions', header: '', sortable: false, render: actions },
          ]} />
      </Card>

      <Drawer open={!!sel} onClose={() => setSel(null)} title={sel?.full_name || ''} subtitle={sel?.email} actions={sel && actions(sel)}>
        {sel && <KV items={[['Organization', sel.organization], ['Status', <Status key="s" s={sel.status} />], ['Requested role', ROLE_LABEL[sel.requested_role]],
          ['Approved role', sel.approved_role ? ROLE_LABEL[sel.approved_role] : '—'], ['E-mail verification', sel.email_verification], ['Verified at', fmtDateTime(sel.email_verified_at)],
          ['Requested at', fmtDateTime(sel.created_at)], ['Reviewed by', sel.reviewed_by || '—'], ['Reviewed at', fmtDateTime(sel.reviewed_at)],
          ['Rejection reason', sel.rejection_reason || '—'], ['Information requested', sel.info_message || '—'], ['Via access link', sel.registration_link || '—']]} />}
      </Drawer>

      <Modal open={!!action} onClose={() => setAction(null)} width={520}
        title={action ? { approve: 'Approve access request', reject: 'Reject access request', info: 'Request more information' }[action.kind] : ''}
        footer={<><button className="btn" onClick={() => setAction(null)}>Cancel</button>
          <button className="btn btn-primary" onClick={decide} disabled={busy || (action?.kind === 'info' && text.trim().length < 3)}>{busy && <Spinner />}{action ? { approve: 'Approve and activate', reject: 'Reject request', info: 'Send request' }[action.kind] : ''}</button></>}>
        {action && (
          <div className="space-y-3 text-sm">
            <p><b>{action.row.full_name}</b> ({action.row.email}) requested <b>{ROLE_LABEL[action.row.requested_role]}</b>.</p>
            {action.kind === 'approve' && (
              <fieldset className="space-y-2">
                <legend className="mb-1 text-xs text-muted">Role to grant (you may grant a different role than requested)</legend>
                {TENANT_ROLES.map((r) => (
                  <label key={r} className={`flex cursor-pointer items-center gap-2 rounded-lg border p-2.5 ${role === r ? 'border-accent bg-accent/5' : 'border-line'}`}>
                    <input type="radio" name="grant" checked={role === r} onChange={() => setRole(r)} />{ROLE_LABEL[r]}{r === action.row.requested_role && <span className="chip">requested</span>}
                  </label>))}
                <p className="text-xs text-muted">The account is created and activated immediately; the applicant signs in with their e-mail and the password they chose.</p>
              </fieldset>)}
            {action.kind !== 'approve' && (
              <label className="block text-xs">{action.kind === 'reject' ? 'Reason (optional — shared with the applicant)' : 'What do you need to know? (sent to the applicant)'}
                <textarea className="input mt-1 h-24" value={text} onChange={(e) => setText(e.target.value)} maxLength={500} /></label>)}
            <ErrorBox error={err} />
          </div>)}
      </Modal>

      <Modal open={linkOpen} onClose={() => { setLinkOpen(false); links.refresh() }} title="Organisation access links" width={640} footer={<button className="btn" onClick={() => setLinkOpen(false)}>Close</button>}>
        {linkOpen && <AccessLinks links={links} onFilter={(id) => { setLinkFilter(id); setTab('all'); setLinkOpen(false) }} />}
      </Modal>
    </div>
  )
}

function CopyLinkButton({ url }) {
  const [done, setDone] = useState(false)
  if (!url) return null
  return (
    <button className="btn" title="Copy link" aria-label="Copy access link"
      onClick={async () => { try { await navigator.clipboard.writeText(url); setDone(true); setTimeout(() => setDone(false), 1500) } catch { /* clipboard blocked */ } }}>
      {done ? <Check size={13} className="text-good" /> : <Copy size={13} />}
    </button>
  )
}

const SEND_STATUS = { sent: 'sent (provider accepted)', pending: 'pending — e-mail not configured', failed: 'failed', invalid: 'invalid address', domain_not_allowed: 'domain not allowed for this link' }

function SendLink({ link, onDone }) {
  const [emails, setEmails] = useState('')
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const [results, setResults] = useState(null)
  async function send(e) {
    e.preventDefault()
    setBusy(true); setErr(null)
    try {
      const r = await api(`/admin/registration-links/${link.id}/send`, { method: 'POST', expect: 'object',
        body: { emails: emails.split(/[\s,;]+/).filter(Boolean).slice(0, 20), message } })
      setResults(r.results)
    } catch (e2) { setErr(e2) } finally { setBusy(false) }
  }
  return (
    <div className="space-y-3 rounded-lg border border-line p-3">
      <div className="text-sm font-medium">E-mail link {link.id}</div>
      {results ? (
        <>
          <ul className="space-y-1 text-xs">{results.map((r) => <li key={r.email} className="flex justify-between gap-2"><span className="mono">{r.email}</span><span className={r.status === 'sent' ? 'text-good' : r.status === 'pending' ? 'text-warn' : 'text-crit'}>{SEND_STATUS[r.status] || r.status}</span></li>)}</ul>
          <button className="btn" onClick={onDone}>Done</button>
        </>
      ) : (
        <form onSubmit={send} className="space-y-2">
          <label className="block text-xs">Recipients (up to 20, comma or newline separated)<textarea className="input mt-1 h-20" value={emails} onChange={(e) => setEmails(e.target.value)} placeholder="colleague@company.com" /></label>
          <label className="block text-xs">Message (optional)<input className="input mt-1" value={message} onChange={(e) => setMessage(e.target.value)} maxLength={500} /></label>
          <ErrorBox error={err} />
          <div className="flex gap-2"><button className="btn btn-primary" disabled={busy || !emails.trim()}>{busy ? <Spinner /> : <Mail size={14} />}Send</button><button type="button" className="btn" onClick={onDone}>Cancel</button></div>
        </form>)}
    </div>
  )
}

function AccessLinks({ links, onFilter }) {
  const [sendFor, setSendFor] = useState(null)
  const [form, setForm] = useState({ description: '', ttl_days: 30, max_uses: '', domains: '' })
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const [created, setCreated] = useState(null)
  async function create(e) {
    e.preventDefault()
    setBusy(true); setErr(null)
    try {
      const r = await api('/admin/registration-links', { method: 'POST', expect: 'object', body: {
        description: form.description, ttl_days: Number(form.ttl_days), max_uses: form.max_uses ? Number(form.max_uses) : null,
        allowed_domains: form.domains.split(/[\s,]+/).filter(Boolean) } })
      setCreated(r); links.refresh()
    } catch (e2) { setErr(e2) } finally { setBusy(false) }
  }
  async function revoke(id) { try { await api(`/admin/registration-links/${id}/revoke`, { method: 'POST' }); links.refresh() } catch (e2) { setErr(e2) } }
  return (
    <div className="space-y-4">
      <p className="text-sm text-muted">Anyone holding an access link can <b>request</b> access to your organisation — every request still needs your approval. Restrict links to your company's e-mail domains where possible.</p>
      {created ? (
        <div className="space-y-3">
          <OneTimeNotice>Expires {fmtDateTime(created.expires_at)}{created.max_uses ? `; usable ${created.max_uses} times` : ''}{created.allowed_domains.length ? `; only ${created.allowed_domains.join(', ')}` : ''}. You can copy it again from the list while it is active, and revoke it at any time.</OneTimeNotice>
          <CopyField label="Access link" value={created.url} />
          <button className="btn" onClick={() => setCreated(null)}><Plus size={14} />Create another</button>
        </div>
      ) : (
        <form onSubmit={create} className="grid gap-3 sm:grid-cols-2">
          <label className="text-xs sm:col-span-2">Description<input className="input mt-1" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} maxLength={200} placeholder="e.g. SRE team onboarding" /></label>
          <label className="text-xs">Valid for (days)<input type="number" min="1" max="90" className="input mt-1" value={form.ttl_days} onChange={(e) => setForm({ ...form, ttl_days: e.target.value })} /></label>
          <label className="text-xs">Max requests (optional)<input type="number" min="1" className="input mt-1" value={form.max_uses} onChange={(e) => setForm({ ...form, max_uses: e.target.value })} /></label>
          <label className="text-xs sm:col-span-2">Allowed e-mail domains (optional)<input className="input mt-1" value={form.domains} onChange={(e) => setForm({ ...form, domains: e.target.value })} placeholder="company.com, company.co.uk" /></label>
          <div className="sm:col-span-2"><ErrorBox error={err} /></div>
          <div className="sm:col-span-2"><button className="btn btn-primary" disabled={busy}>{busy ? <Spinner /> : <Link2 size={14} />}Create access link</button></div>
        </form>)}
      {sendFor && <SendLink link={sendFor} onDone={() => setSendFor(null)} />}
      <DataTable rows={links.data} loading={links.loading} error={links.error} rowKey={(r) => r.id} empty="No access links yet" dense
        columns={[
          { key: 'id', header: 'Link', render: (r) => <div><span className="mono text-xs">{r.id}</span>{r.description && <div className="text-[11px] text-muted">{r.description}</div>}</div> },
          { key: 'state', header: 'State', render: (r) => <StateChip state={r.state} /> },
          { key: 'allowed_domains', header: 'Domains', sortable: false, render: (r) => <span className="text-xs">{r.allowed_domains.join(', ') || 'any'}</span> },
          { key: 'requests', header: 'Requests', align: 'right', sortValue: (r) => r.requests?.total || 0, render: (r) => (
            <button className="text-xs text-accent hover:underline disabled:text-muted disabled:no-underline" disabled={!r.requests?.total} onClick={() => onFilter(r.id)} title="Show requests received through this link">
              {r.requests?.total || 0}{r.requests?.open ? ` (${r.requests.open} open)` : ''}{r.max_uses ? ` / ${r.max_uses}` : ''}</button>) },
          { key: 'expires_at', header: 'Expires', render: (r) => <span className="mono text-xs">{fmtDateTime(r.expires_at).slice(0, 16)}</span> },
          { key: 'actions', header: '', sortable: false, render: (r) => r.state === 'active' ? (
            <div className="flex justify-end gap-1"><CopyLinkButton url={r.url} />
              <button className="btn" title="E-mail link" aria-label={`E-mail link ${r.id}`} onClick={() => setSendFor(r)}><Mail size={13} /></button>
              <button className="btn" onClick={() => revoke(r.id)}>Revoke</button></div>) : null },
        ]} />
    </div>
  )
}
