import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { AnimatePresence, motion } from 'framer-motion'
import { ArrowRight, Building2, Check, CheckCircle2, Circle, KeyRound, Loader2, MailPlus, Pause, Play, Plus, Server, UserPlus } from 'lucide-react'
import { api, session } from '../services/api'
import { usePoll } from '../hooks/usePoll'
import DataTable from '../components/DataTable'
import { ConfirmationDialog, Drawer, EmptyState, KV, MetricCard, Modal, PageHeader, RefreshButton, Reveal, SearchInput, StatusIndicator } from '../components/ds'
import { useToast } from '../components/Toast'
import { Card, ErrorBox, HealthBadge, Spinner, fmtDateTime } from '../components/ui'
import { EnrollmentTokenForm, InviteForm, ROLE_LABEL, StateChip } from '../components/admin'

const REGIONS = ['eu-west-1', 'eu-central-1', 'us-east-1', 'us-west-2', 'ap-south-1', 'ap-southeast-1']
export const notifyTenantsChanged = () => window.dispatchEvent(new Event('nexora:tenants-changed'))

function progress(t) {
  return [
    { label: 'Organization created', done: true },
    { label: 'Collector connected', done: t.collectors > 0 },
    { label: 'Administrator invited', done: t.admins > 0 || t.pending_invitations > 0 },
    { label: 'Administrator active', done: t.admins > 0 },
  ]
}

function ProgressDots({ steps }) {
  const done = steps.filter((s) => s.done).length
  return (
    <div className="flex items-center gap-2" title={steps.map((s) => `${s.done ? '✓' : '○'} ${s.label}`).join('\n')}>
      <div className="flex gap-1">{steps.map((s) => <span key={s.label} className={`h-1.5 w-5 rounded-full ${s.done ? 'bg-accent' : 'bg-line'}`} />)}</div>
      <span className="text-[11px] text-muted">{done === steps.length ? 'complete' : `${done}/${steps.length}`}</span>
    </div>
  )
}

export default function Organizations() {
  const nav = useNavigate()
  const { push } = useToast()
  const operator = session.user?.role === 'platform_operator'
  const [q, setQ] = useState('')
  const [wizard, setWizard] = useState(false)
  const [selected, setSelected] = useState(null)
  const t = usePoll((signal) => (operator ? api('/admin/tenants', { signal, expect: 'array' }) : Promise.resolve([])), 5000)
  const rows = useMemo(() => (t.data || []).filter((x) => !q || `${x.name} ${x.id} ${x.region} ${x.status}`.toLowerCase().includes(q.toLowerCase())), [t.data, q])
  if (!operator) return <div><PageHeader title="Organizations" /><EmptyState title="Platform operators only" Icon={Building2}>Customer organisations are managed by the NEXORA platform operator.</EmptyState></div>

  const all = t.data || []
  const sum = (k) => all.reduce((a, x) => a + (x[k] || 0), 0)
  function openConsole(tenant) { session.setTenant(tenant.id); notifyTenantsChanged(); nav('/') }

  return (
    <div className="space-y-4">
      <PageHeader title="Organizations"
        description="Customer organisations on this platform. Onboarding: create the organisation → issue an expiring enrollment token → the customer's collector connects over HTTPS → invite the customer's administrator, who creates their own account."
        actions={<><RefreshButton onClick={t.refresh} loading={t.loading} /><button className="btn btn-primary" onClick={() => setWizard(true)}><Plus size={14} />Onboard organization</button></>} />
      <Reveal className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <MetricCard label="Organizations" value={all.length} Icon={Building2} />
        <MetricCard label="Active" value={all.filter((x) => x.status === 'active').length} tone="ok" hint={`${all.filter((x) => x.status !== 'active').length} suspended`} />
        <MetricCard label="Collectors online" value={sum('collectors_online')} Icon={Server} hint={`of ${sum('collectors')} registered`} />
        <MetricCard label="Pending invitations" value={sum('pending_invitations')} Icon={MailPlus} />
      </Reveal>
      {!t.loading && !all.length ? (
        <Card><EmptyState title="No customer organisations yet" Icon={Building2}>
          <p>Onboard your first customer: you'll create the organisation, generate a collector enrollment token and invite their administrator.</p>
          <button className="btn btn-primary mt-3" onClick={() => setWizard(true)}><Plus size={14} />Onboard organization</button>
        </EmptyState></Card>
      ) : (
        <Card actions={<SearchInput value={q} onChange={setQ} placeholder="Search organisations…" label="Search" />}>
          <DataTable rows={rows} loading={t.loading} error={t.error} onRetry={t.refresh} rowKey={(r) => r.id} onRowClick={(r) => setSelected(r.id)} empty="No matching organisations"
            columns={[
              { key: 'name', header: 'Organization', render: (r) => <div><div className="font-medium">{r.name}</div><div className="mono text-[11px] text-muted">{r.id}</div></div> },
              { key: 'region', header: 'Region', render: (r) => <span className="mono text-xs">{r.region}</span> },
              { key: 'status', header: 'Status', render: (r) => <StateChip state={r.status} /> },
              { key: 'progress', header: 'Onboarding', sortValue: (r) => progress(r).filter((s) => s.done).length, render: (r) => <ProgressDots steps={progress(r)} /> },
              { key: 'collectors', header: 'Collectors', align: 'right', render: (r) => `${r.collectors_online}/${r.collectors} online` },
              { key: 'users', header: 'Users', align: 'right', render: (r) => <span>{r.users}{r.pending_invitations ? <span className="text-muted"> +{r.pending_invitations} invited</span> : ''}</span> },
              { key: 'created_at', header: 'Created', render: (r) => <span className="mono text-xs">{fmtDateTime(r.created_at).slice(0, 10)}</span> },
            ]} />
        </Card>
      )}
      <OrgDrawer tenant={all.find((x) => x.id === selected)} onClose={() => setSelected(null)} onChanged={t.refresh} onOpenConsole={openConsole} push={push} />
      <OnboardingWizard open={wizard} onClose={() => { setWizard(false); t.refresh() }} onCreated={() => { t.refresh(); notifyTenantsChanged() }} onOpenConsole={openConsole} />
    </div>
  )
}

// ------------------------------------------------------------------ organisation drawer
function OrgDrawer({ tenant, onClose, onChanged, onOpenConsole, push }) {
  const tid = tenant?.id
  const cols = usePoll((signal) => (tid ? api('/admin/collectors', { signal, tenantOverride: tid, expect: 'array' }) : Promise.resolve(null)), 5000, [tid])
  const invs = usePoll((signal) => (tid ? api('/admin/invitations', { signal, tenantOverride: tid, expect: 'array' }) : Promise.resolve(null)), 8000, [tid])
  const users = usePoll((signal) => (tid ? api('/admin/users', { signal, tenantOverride: tid, expect: 'array' }) : Promise.resolve(null)), 8000, [tid])
  const [panel, setPanel] = useState(null)      // 'token' | 'invite'
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  async function toggleStatus() {
    setBusy(true)
    try {
      await api(`/admin/tenants/${tid}/${tenant.status === 'active' ? 'deactivate' : 'activate'}`, { method: 'POST', body: tenant.status === 'active' ? { reason: 'suspended by platform operator' } : undefined })
      push({ title: tenant.status === 'active' ? 'Organisation suspended' : 'Organisation activated', message: tenant.name, tone: 'success' })
      setConfirm(false); onChanged()
    } catch (e) { push({ title: 'Update failed', message: e.message, tone: 'error' }) } finally { setBusy(false) }
  }
  const close = () => { setPanel(null); onClose() }
  return (
    <Drawer open={!!tenant} onClose={close} title={tenant?.name || ''} subtitle={tenant ? `${tenant.id} · ${tenant.region}` : ''} width={620}
      actions={tenant && <button className="btn" onClick={() => onOpenConsole(tenant)}>Open dashboards<ArrowRight size={13} /></button>}>
      {tenant && (
        <div className="space-y-5">
          <section>
            <div className="label mb-2">Onboarding</div>
            <ol className="space-y-1.5">
              {progress(tenant).map((s) => (
                <li key={s.label} className="flex items-center gap-2 text-sm">
                  {s.done ? <CheckCircle2 size={16} className="text-good" aria-hidden /> : <Circle size={16} className="text-muted" aria-hidden />}
                  <span className={s.done ? '' : 'text-muted'}>{s.label}</span>
                </li>))}
            </ol>
            <div className="mt-3 flex flex-wrap gap-2">
              <button className="btn" disabled={tenant.status !== 'active'} onClick={() => setPanel(panel === 'token' ? null : 'token')}><KeyRound size={14} />Issue enrollment token</button>
              <button className="btn" disabled={tenant.status !== 'active'} onClick={() => setPanel(panel === 'invite' ? null : 'invite')}><UserPlus size={14} />Invite administrator</button>
              <button className={`btn ${tenant.status === 'active' ? 'text-crit' : ''}`} onClick={() => setConfirm(true)}>{tenant.status === 'active' ? <><Pause size={14} />Suspend</> : <><Play size={14} />Activate</>}</button>
            </div>
            <AnimatePresence mode="wait">
              {panel && (
                <motion.div key={panel} initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: 'auto' }} exit={{ opacity: 0, height: 0 }} className="mt-3 overflow-hidden rounded-lg border border-line p-3">
                  {panel === 'token' ? <EnrollmentTokenForm tenantId={tid} onCreated={onChanged} />
                    : <InviteForm tenantId={tid} roles={['tenant_admin']} defaultRole="tenant_admin" submitLabel="Invite administrator" onCreated={() => { invs.refresh(); onChanged() }} />}
                </motion.div>)}
            </AnimatePresence>
          </section>
          <KV items={[['Status', <StateChip key="s" state={tenant.status} />], ['Created', fmtDateTime(tenant.created_at)], ['Users', tenant.users], ['Collectors', `${tenant.collectors_online}/${tenant.collectors} online`], ['Monitored sources', tenant.sources], ['Pending invitations', tenant.pending_invitations]]} />
          <section>
            <div className="label mb-2">Collectors (devices)</div>
            {!cols.data ? <Spinner /> : !cols.data.length ? <p className="text-xs text-muted">No collector has enrolled yet.</p> : (
              <ul className="divide-y divide-line rounded-lg border border-line">
                {cols.data.map((c) => (
                  <li key={c.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
                    <span className="mono font-medium">{c.id}</span>
                    <span className="flex items-center gap-2">{c.environment && <span className="chip">{c.environment}</span>}<StatusIndicator state={{ online: 'ok', degraded: 'warn', offline: 'crit', revoked: 'crit' }[c.fleet_status] || 'idle'} label={c.fleet_status} />{c.fleet_status !== 'revoked' && <HealthBadge state={c.health_state} />}</span>
                  </li>))}
              </ul>)}
          </section>
          <section>
            <div className="label mb-2">People</div>
            {!users.data || !invs.data ? <Spinner /> : !users.data.length && !invs.data.length ? <p className="text-xs text-muted">Nobody invited yet.</p> : (
              <ul className="divide-y divide-line rounded-lg border border-line">
                {users.data.map((u) => <li key={`u${u.id}`} className="flex items-center justify-between gap-2 px-3 py-2 text-xs"><span><b>{u.display_name}</b> <span className="text-muted">{u.email || u.username}</span></span><span className="flex gap-2"><span className="chip">{ROLE_LABEL[u.role]}</span><StateChip state={u.is_active ? 'active' : 'inactive'} /></span></li>)}
                {invs.data.filter((i) => i.state !== 'accepted').map((i) => <li key={i.id} className="flex items-center justify-between gap-2 px-3 py-2 text-xs"><span className="text-muted">{i.email}</span><span className="flex gap-2"><span className="chip">{ROLE_LABEL[i.role]}</span><StateChip state={i.state} /></span></li>)}
              </ul>)}
          </section>
        </div>)}
      <ConfirmationDialog open={confirm} busy={busy} onCancel={() => setConfirm(false)} onConfirm={toggleStatus}
        title={tenant?.status === 'active' ? 'Suspend organisation' : 'Activate organisation'} tone={tenant?.status === 'active' ? 'danger' : undefined}
        confirmLabel={tenant?.status === 'active' ? 'Suspend' : 'Activate'}
        message={tenant?.status === 'active' ? `Users of ${tenant?.name} can no longer sign in, and its collectors are rejected until the organisation is activated again. Data is retained.` : `Users and collectors of ${tenant?.name} can connect again.`} />
    </Drawer>
  )
}

// ------------------------------------------------------------------ onboarding wizard
const STEPS = ['Organization', 'Collector enrollment', 'Administrator', 'Connection']

function OnboardingWizard({ open, onClose, onCreated, onOpenConsole }) {
  const [step, setStep] = useState(0)
  const [tenant, setTenant] = useState(null)
  const [token, setToken] = useState(null)
  const [invite, setInvite] = useState(null)
  const [form, setForm] = useState({ name: '', region: REGIONS[0], tenant_id: '' })
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const tid = tenant?.id
  const watching = open && step === 3 && tid
  const cols = usePoll((signal) => (watching ? api('/admin/collectors', { signal, tenantOverride: tid, expect: 'array' }) : Promise.resolve(null)), 3000, [watching, tid])
  const invs = usePoll((signal) => (watching ? api('/admin/invitations', { signal, tenantOverride: tid, expect: 'array' }) : Promise.resolve(null)), 5000, [watching, tid])

  function reset() { setStep(0); setTenant(null); setToken(null); setInvite(null); setForm({ name: '', region: REGIONS[0], tenant_id: '' }); setErr(null) }
  function close() { reset(); onClose() }

  async function createOrg(e) {
    e.preventDefault()
    setBusy(true); setErr(null)
    try {
      const body = { name: form.name.trim(), region: form.region, ...(form.tenant_id.trim() && { tenant_id: form.tenant_id.trim() }) }
      const r = await api('/admin/tenants', { method: 'POST', body, expect: 'object' })
      setTenant(r.tenant); onCreated(); setStep(1)
    } catch (e2) { setErr(e2) } finally { setBusy(false) }
  }

  const connected = (cols.data || []).filter((c) => c.fleet_status !== 'revoked')
  const adminState = invs.data?.find((i) => i.role === 'tenant_admin')?.state
  const footer = (
    <div className="flex w-full items-center justify-between gap-2">
      <span className="text-xs text-muted">{tenant ? <>Organisation <span className="mono">{tenant.id}</span></> : 'Step 1 of 4'}</span>
      <div className="flex gap-2">
        {step === 0 && <button className="btn" onClick={close}>Cancel</button>}
        {(step === 1 || step === 2) && <button className="btn" onClick={() => setStep(step + 1)}>{(step === 1 ? token : invite) ? 'Continue' : 'Skip for now'}<ArrowRight size={13} /></button>}
        {step === 3 && <><button className="btn" onClick={close}>Finish</button><button className="btn btn-primary" onClick={() => { const t = tenant; close(); onOpenConsole(t) }}>Open dashboards<ArrowRight size={13} /></button></>}
      </div>
    </div>
  )
  return (
    <Modal open={open} onClose={close} title="Onboard a customer organisation" width={660} footer={footer}>
      <ol className="mb-5 grid grid-cols-4 gap-2" aria-label="Onboarding progress">
        {STEPS.map((s, i) => (
          <li key={s} className="min-w-0" aria-current={i === step ? 'step' : undefined}>
            <div className={`h-1 rounded-full transition-colors ${i <= step ? 'bg-accent' : 'bg-line'}`} />
            <div className={`mt-1.5 flex items-center gap-1 truncate text-[11px] ${i === step ? 'font-semibold text-text' : 'text-muted'}`}>
              {i < step ? <Check size={11} className="text-good" aria-hidden /> : <span className="mono">{i + 1}</span>}{s}
            </div>
          </li>))}
      </ol>
      <AnimatePresence mode="wait">
        <motion.div key={step} initial={{ opacity: 0, x: 12 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0, x: -12 }} transition={{ duration: 0.16 }}>
          {step === 0 && (
            <form onSubmit={createOrg} className="grid gap-3 sm:grid-cols-2">
              <p className="text-sm text-muted sm:col-span-2">Creates an isolated tenant with default health thresholds. No users or devices are created yet.</p>
              <label className="text-xs sm:col-span-2">Organisation name<input className="input mt-1" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} minLength={2} maxLength={100} required autoFocus placeholder="e.g. Contoso Logistics" /></label>
              <label className="text-xs">Data region<select className="input mt-1" value={form.region} onChange={(e) => setForm({ ...form, region: e.target.value })}>{REGIONS.map((r) => <option key={r}>{r}</option>)}</select></label>
              <label className="text-xs">Tenant identifier (optional)<input className="input mono mt-1" value={form.tenant_id} onChange={(e) => setForm({ ...form, tenant_id: e.target.value.toLowerCase() })} placeholder="tenant-… (derived from name)" pattern="tenant-[a-z0-9-]{1,32}" /></label>
              <div className="sm:col-span-2"><ErrorBox error={err} /></div>
              <div className="sm:col-span-2"><button className="btn btn-primary" disabled={busy || form.name.trim().length < 2}>{busy ? <Spinner /> : <Building2 size={14} />}Create organisation</button></div>
            </form>)}
          {step === 1 && (
            <div className="space-y-3">
              <p className="text-sm text-muted">Generate an expiring enrollment token for the customer's first collector. Give it to whoever installs the collector — over a secure channel.</p>
              <EnrollmentTokenForm tenantId={tid} onCreated={setToken} />
            </div>)}
          {step === 2 && (
            <div className="space-y-3">
              <p className="text-sm text-muted">Invite the customer's administrator. They choose their own username and password; you never see it. They can then invite their own team.</p>
              <InviteForm tenantId={tid} roles={['tenant_admin']} defaultRole="tenant_admin" submitLabel="Invite administrator" onCreated={setInvite} />
            </div>)}
          {step === 3 && (
            <div className="space-y-3">
              <p className="text-sm text-muted">Live status — this updates automatically as the collector connects and the administrator accepts.</p>
              <ul className="space-y-2">
                <StatusRow done label="Organisation created" detail={`${tenant.name} · ${tenant.region}`} />
                <StatusRow done={!!token} label="Enrollment token issued" detail={token ? `${token.id} · expires ${fmtDateTime(token.expires_at)}` : 'skipped — issue one later from the organisation panel'} />
                <StatusRow done={connected.length > 0} waiting={!!token && !connected.length} label={connected.length ? `Collector connected (${connected.length})` : 'Waiting for the collector to enroll…'}
                  detail={connected.length ? connected.map((c) => `${c.id}${c.environment ? ` · ${c.environment}` : ''} · ${c.fleet_status}`).join(', ') : 'Start the collector with the configuration from step 2.'} />
                <StatusRow done={adminState === 'accepted'} waiting={adminState === 'pending'} label={adminState === 'accepted' ? 'Administrator account created' : adminState === 'pending' ? 'Waiting for the administrator to accept…' : 'Administrator not invited'}
                  detail={invite ? invite.invitation.email : 'invite one later from the organisation panel'} />
              </ul>
            </div>)}
        </motion.div>
      </AnimatePresence>
    </Modal>
  )
}

function StatusRow({ done, waiting, label, detail }) {
  return (
    <li className="flex items-start gap-2.5 rounded-lg border border-line px-3 py-2.5">
      {done ? <CheckCircle2 size={17} className="mt-0.5 text-good" aria-hidden /> : waiting ? <Loader2 size={17} className="mt-0.5 animate-spin text-accent" aria-hidden /> : <Circle size={17} className="mt-0.5 text-muted" aria-hidden />}
      <div className="min-w-0"><div className="text-sm font-medium">{label}</div><div className="truncate text-xs text-muted">{detail}</div></div>
    </li>
  )
}
