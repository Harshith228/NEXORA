import { useState } from 'react'
import { motion } from 'framer-motion'
import { Check, Copy, KeyRound, Mail, ShieldAlert, UserPlus } from 'lucide-react'
import { api } from '../services/api'
import { ErrorBox, Spinner, fmtDateTime } from './ui'

export const COLLECTOR_SAAS_URL = (import.meta.env.VITE_COLLECTOR_SAAS_URL || 'https://localhost:8443').replace(/\/$/, '')
export const ROLE_LABEL = { platform_operator: 'Platform operator', tenant_admin: 'Administrator', incident_responder: 'Incident responder', tenant_viewer: 'Viewer' }
export const TENANT_ROLES = ['tenant_admin', 'incident_responder', 'tenant_viewer']
const STATE_CLS = {
  active: 'bg-good/15 text-good', pending: 'bg-info/15 text-info', accepted: 'bg-good/15 text-good', online: 'bg-good/15 text-good',
  expired: 'bg-panel-2 text-muted', exhausted: 'bg-panel-2 text-muted', revoked: 'bg-crit/15 text-crit', suspended: 'bg-crit/15 text-crit',
  inactive: 'bg-panel-2 text-muted', locked: 'bg-warn/15 text-warn', degraded: 'bg-warn/15 text-warn', offline: 'bg-crit/15 text-crit',
  registered: 'bg-info/15 text-info', 'setup pending': 'bg-info/15 text-info',
}
export function StateChip({ state }) {
  return <span className={`chip capitalize ${STATE_CLS[state] || ''}`}>{state}</span>
}

export function CopyField({ value, label, multiline }) {
  const [copied, setCopied] = useState(false)
  async function copy() {
    try { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1500) } catch { /* clipboard blocked */ }
  }
  return (
    <div>
      {label && <div className="label mb-1">{label}</div>}
      <div className="flex items-start gap-2">
        {multiline
          ? <pre className="mono max-h-48 flex-1 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-bg p-2.5 text-xs">{value}</pre>
          : <input readOnly value={value} onFocus={(e) => e.target.select()} className="input mono flex-1 text-xs" aria-label={label || 'Value'} />}
        <button type="button" className="btn shrink-0" onClick={copy} aria-label={`Copy ${label || 'value'}`}>{copied ? <Check size={14} className="text-good" /> : <Copy size={14} />}</button>
      </div>
    </div>
  )
}

export function OneTimeNotice({ children }) {
  return (
    <div className="flex items-start gap-2 rounded-lg border border-warn/40 bg-warn/10 px-3 py-2 text-xs">
      <ShieldAlert size={14} className="mt-0.5 shrink-0 text-warn" aria-hidden />
      <span>{children}</span>
    </div>
  )
}

/** Configuration for the customer-environment collector agent (collector/): what the installer puts in its .env */
export function agentEnv(tenantId, token, environment) {
  const slug = (tenantId || '').replace(/^tenant-/, '').slice(0, 24)
  return [
    `TENANT_ID=${tenantId}`,
    `COLLECTOR_ID=col-${slug}-01`,
    `SAAS_URL=${COLLECTOR_SAAS_URL.replace('localhost', '127.0.0.1')}`,
    'CA_CERT=certificates/ca.pem              # CA that signed the NEXORA SaaS certificate',
    `ENROLLMENT_TOKEN=${token}`,
    ...(environment ? [`COLLECTOR_ENVIRONMENT=${environment}`] : []),
    'SOURCE_SALT=<generate a long random value; it never leaves your environment>',
    'PROBE_MODE=real                          # mock = simulated environment',
  ].join(String.fromCharCode(10))
}

export function collectorEnv(tenantId, token, environment) {
  return [
    `COLLECTOR_TENANT_ID=${tenantId}`,
    `COLLECTOR_ID=col-${(tenantId || '').replace(/^tenant-/, '').slice(0, 24)}-01`,
    `COLLECTOR_SAAS_URL=${COLLECTOR_SAAS_URL}`,
    `COLLECTOR_ENROLLMENT_TOKEN=${token}`,
    ...(environment ? [`COLLECTOR_ENVIRONMENT=${environment}`] : []),
  ].join('\n')
}

// ------------------------------------------------------------------ enrollment token
const ENVS = [['production', 'Production'], ['staging', 'Staging'], ['dev', 'Development'], ['', 'Unlabelled']]
const TTLS = [[1, '1 hour'], [24, '24 hours'], [72, '3 days'], [168, '7 days']]

export function EnrollmentTokenForm({ tenantId, onCreated, compact, flavor = 'simulator' }) {
  const [form, setForm] = useState({ description: '', environment: 'production', ttl_hours: 24, max_uses: 1 })
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const [result, setResult] = useState(null)
  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }))

  async function create(e) {
    e.preventDefault()
    setBusy(true); setErr(null)
    try {
      const body = { description: form.description, ttl_hours: Number(form.ttl_hours), max_uses: Number(form.max_uses) || 1,
        ...(form.environment && { environment: form.environment }) }
      const r = await api('/admin/enrollment-tokens', { method: 'POST', body, tenantOverride: tenantId || undefined, expect: 'object' })
      setResult(r); onCreated?.(r)
    } catch (e2) { setErr(e2) } finally { setBusy(false) }
  }

  if (result) {
    return (
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="space-y-3">
        <OneTimeNotice>This token is shown <b>once</b> and only its hash is stored. It expires {fmtDateTime(result.expires_at)} and can enroll {result.max_uses} collector{result.max_uses > 1 ? 's' : ''}.</OneTimeNotice>
        <CopyField label="Enrollment token" value={result.token} />
        {flavor === 'agent'
          ? <CopyField label="Collector agent configuration (collector/.env)" value={agentEnv(result.tenant_id, result.token, result.environment)} multiline />
          : <CopyField label="Collector configuration (config/<collector>.env)" value={collectorEnv(result.tenant_id, result.token, result.environment)} multiline />}
        <p className="text-xs text-muted">The collector exchanges this token over HTTPS for its own device credential. It never becomes a user account.</p>
      </motion.div>
    )
  }
  return (
    <form onSubmit={create} className={`grid gap-3 ${compact ? '' : 'sm:grid-cols-2'}`}>
      <label className="text-xs sm:col-span-2">Description<input className="input mt-1" value={form.description} onChange={set('description')} maxLength={200} placeholder="e.g. Frankfurt data centre, rack 4" /></label>
      <label className="text-xs">Environment<select className="input mt-1" value={form.environment} onChange={set('environment')}>{ENVS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
      <label className="text-xs">Expires after<select className="input mt-1" value={form.ttl_hours} onChange={set('ttl_hours')}>{TTLS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
      <label className="text-xs">Collectors it may enroll<input type="number" min="1" max="100" className="input mt-1" value={form.max_uses} onChange={set('max_uses')} /></label>
      <div className="sm:col-span-2"><ErrorBox error={err} /></div>
      <div className="sm:col-span-2"><button className="btn btn-primary" disabled={busy}>{busy ? <Spinner /> : <KeyRound size={14} />}Generate enrollment token</button></div>
    </form>
  )
}

// ------------------------------------------------------------------ invitation
export function InviteForm({ tenantId, roles = TENANT_ROLES, defaultRole = 'tenant_viewer', onCreated, submitLabel = 'Send invitation' }) {
  const [form, setForm] = useState({ email: '', display_name: '', role: defaultRole, ttl_hours: 72 })
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const [result, setResult] = useState(null)
  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }))

  async function invite(e) {
    e.preventDefault()
    setBusy(true); setErr(null)
    try {
      const r = await api('/admin/invitations', { method: 'POST', tenantOverride: tenantId || undefined, expect: 'object',
        body: { email: form.email.trim(), display_name: form.display_name, role: form.role, ttl_hours: Number(form.ttl_hours) } })
      setResult(r); onCreated?.(r)
    } catch (e2) { setErr(e2) } finally { setBusy(false) }
  }

  if (result) return <InvitationResult result={result} />
  return (
    <form onSubmit={invite} className="grid gap-3 sm:grid-cols-2">
      <label className="text-xs sm:col-span-2">Work email<input type="email" required className="input mt-1" value={form.email} onChange={set('email')} placeholder="name@customer.com" autoComplete="off" /></label>
      <label className="text-xs">Full name (optional)<input className="input mt-1" value={form.display_name} onChange={set('display_name')} maxLength={100} /></label>
      <label className="text-xs">Role<select className="input mt-1" value={form.role} onChange={set('role')}>{roles.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}</select></label>
      <label className="text-xs">Link valid for<select className="input mt-1" value={form.ttl_hours} onChange={set('ttl_hours')}><option value={24}>24 hours</option><option value={72}>3 days</option><option value={168}>7 days</option></select></label>
      <div className="sm:col-span-2"><ErrorBox error={err} /></div>
      <div className="sm:col-span-2"><button className="btn btn-primary" disabled={busy || !form.email}>{busy ? <Spinner /> : <UserPlus size={14} />}{submitLabel}</button></div>
    </form>
  )
}

export function InvitationResult({ result }) {
  const inv = result.invitation
  return (
    <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="space-y-3">
      <div className="flex items-center gap-2 text-sm">
        <Mail size={15} className={result.email_sent ? 'text-good' : 'text-muted'} aria-hidden />
        {result.email_sent ? <>Invitation emailed to <b>{inv.email}</b>.</> : <>Email delivery is not configured — share this link with <b>{inv.email}</b> through a trusted channel.</>}
      </div>
      <OneTimeNotice>The link works <b>once</b>, expires {fmtDateTime(inv.expires_at)} and is shown only now. Resending issues a new link and disables this one.</OneTimeNotice>
      <CopyField label="Invitation link" value={result.invite_url} />
    </motion.div>
  )
}

export function OneTimeLink({ title, url, expires }) {
  return (
    <div className="space-y-3">
      <OneTimeNotice>{title} Shown once{expires ? `; expires ${fmtDateTime(expires)}` : ''}.</OneTimeNotice>
      <CopyField label="Link" value={url} />
    </div>
  )
}
