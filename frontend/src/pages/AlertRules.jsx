import { useState } from 'react'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import { api, session } from '../services/api'
import { usePoll } from '../hooks/usePoll'
import DataTable from '../components/DataTable'
import { ConfirmationDialog, Modal, PageHeader, RefreshButton, Segmented } from '../components/ds'
import { useToast } from '../components/Toast'
import { Card, ErrorBox, SeverityBadge, Spinner } from '../components/ui'

const METRICS = [['cpu_pct', 'CPU %'], ['mem_pct', 'Memory %'], ['disk_pct', 'Disk %'], ['packet_loss_pct', 'Packet loss %'], ['latency_ms', 'Network latency (ms)'], ['app_response_ms', 'App response (ms)'],
  ['net_mbps', 'Bandwidth (Mbps)'], ['disk_write_mb_s', 'Disk write (MB/s)'], ['disk_read_mb_s', 'Disk read (MB/s)'], ['disk_iops', 'Disk I/O (ops/s)'],
  ['net_pkts_in_s', 'Packets in (/s)'], ['net_pkts_out_s', 'Packets out (/s)'], ['net_errors', 'Network errors (per window)'], ['net_drops', 'Network drops (per window)']]
const EVENTS = [['critical_incident', 'Critical incident open'], ['collector_offline', 'Collector offline'], ['security_incident', 'Security incident open']]
const COND = { gt: '>', gte: '≥', lt: '<', lte: '≤' }
const EMPTY = { name: '', description: '', kind: 'metric', metric: 'cpu_pct', event_type: 'critical_incident', condition: 'gt', threshold: 90,
  severity: 'warning', window_s: 300, cooldown_s: 600, enabled: true, scope: 'tenant' }

export default function AlertRules() {
  const { push } = useToast()
  const manage = (session.user?.permissions || []).includes('alert_rules:manage')
  const isOperator = session.user?.role === 'platform_operator'
  const [scope, setScope] = useState('all')
  const rules = usePoll((signal) => api(`/alerts/rules?scope=${scope}`, { signal, expect: 'array' }), 15000, [scope])
  const [form, setForm] = useState(null)       // {id?, ...fields}
  const [del, setDel] = useState(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)

  async function save() {
    setBusy(true); setErr(null)
    const body = { ...form }
    delete body.id
    body.threshold = body.kind === 'metric' ? Number(body.threshold) : null
    body.window_s = Number(body.window_s); body.cooldown_s = Number(body.cooldown_s)
    if (body.kind === 'metric') delete body.event_type; else delete body.metric
    try {
      await api(form.id ? `/alerts/rules/${form.id}` : '/alerts/rules', { method: form.id ? 'PUT' : 'POST', body })
      push({ title: form.id ? 'Rule updated' : 'Rule created', message: body.name, tone: 'success' })
      setForm(null); rules.refresh()
    } catch (e) { setErr(e) } finally { setBusy(false) }
  }
  async function toggle(r) {
    try {
      await api(`/alerts/rules/${r.id}`, { method: 'PUT', body: { name: r.name, description: r.description, kind: r.kind, metric: r.metric || undefined,
        event_type: r.event_type || undefined, condition: r.condition, threshold: r.threshold, severity: r.severity, window_s: r.window_s,
        cooldown_s: r.cooldown_s, enabled: !r.enabled, scope: r.scope } })
      rules.refresh()
    } catch (e) { push({ title: 'Update failed', message: e.message, tone: 'error' }) }
  }
  async function remove() {
    setBusy(true)
    try { await api(`/alerts/rules/${del.id}`, { method: 'DELETE' }); push({ title: 'Rule deleted', message: del.name, tone: 'success' }); setDel(null); rules.refresh() }
    catch (e) { push({ title: 'Delete failed', message: e.message, tone: 'error' }) } finally { setBusy(false) }
  }
  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value }))
  const field = 'input mt-1'
  return (
    <div className="space-y-4">
      <PageHeader title="Alert Rules" description="Conditions that turn telemetry and incidents into alerts. Platform-wide rules apply to every tenant and are managed by platform operators."
        actions={<>
          <Segmented value={scope} onChange={setScope} label="Scope" options={[{ value: 'all', label: 'All' }, { value: 'tenant', label: 'Tenant' }, { value: 'platform', label: 'Platform' }]} />
          <RefreshButton onClick={rules.refresh} />
          {manage && <button className="btn btn-primary" onClick={() => { setErr(null); setForm({ ...EMPTY }) }}><Plus size={14} />New rule</button>}
        </>} />
      <Card>
        <DataTable rows={rules.data} loading={rules.loading} error={rules.error} onRetry={rules.refresh} rowKey={(r) => r.id} empty="No alert rules"
          columns={[
            { key: 'name', header: 'Rule', render: (r) => <div><div className="font-medium">{r.name}</div><div className="text-[11px] text-muted">{r.description}</div></div> },
            { key: 'scope', header: 'Scope', render: (r) => <span className="chip">{r.scope}</span> },
            { key: 'condition', header: 'Condition', sortable: false, render: (r) => r.kind === 'metric'
              ? <span className="mono text-xs">avg({r.metric}, {Math.round(r.window_s / 60)}m) {COND[r.condition]} {r.threshold}</span>
              : <span className="mono text-xs">{r.event_type}</span> },
            { key: 'severity', header: 'Severity', render: (r) => <SeverityBadge severity={r.severity} /> },
            { key: 'cooldown_s', header: 'Cooldown', align: 'right', render: (r) => `${Math.round(r.cooldown_s / 60)} min` },
            { key: 'enabled', header: 'Enabled', render: (r) => (
              <label className="inline-flex items-center gap-2 text-xs"><input type="checkbox" checked={r.enabled} disabled={!r.editable || !manage} onChange={() => toggle(r)} aria-label={`Enable ${r.name}`} />{r.enabled ? 'on' : 'off'}</label>) },
            { key: 'actions', header: '', sortable: false, render: (r) => r.editable && manage ? (
              <div className="flex gap-1">
                <button className="btn" aria-label={`Edit ${r.name}`} onClick={() => { setErr(null); setForm({ ...EMPTY, ...r, metric: r.metric || 'cpu_pct', event_type: r.event_type || 'critical_incident', threshold: r.threshold ?? 90 }) }}><Pencil size={13} /></button>
                <button className="btn" aria-label={`Delete ${r.name}`} onClick={() => setDel(r)}><Trash2 size={13} /></button>
              </div>) : <span className="text-[11px] text-muted">{r.editable ? '' : 'read-only'}</span> },
          ]} />
      </Card>
      <Modal open={!!form} onClose={() => setForm(null)} title={form?.id ? 'Edit alert rule' : 'New alert rule'} width={560}
        footer={<><button className="btn" onClick={() => setForm(null)}>Cancel</button><button className="btn btn-primary" disabled={busy || !form?.name} onClick={save}>{busy && <Spinner />}Save</button></>}>
        {form && (
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="text-xs sm:col-span-2">Name<input className={field} value={form.name} onChange={set('name')} /></label>
            <label className="text-xs sm:col-span-2">Description<input className={field} value={form.description} onChange={set('description')} /></label>
            <label className="text-xs">Type<select className={field} value={form.kind} onChange={set('kind')}><option value="metric">Metric threshold</option><option value="event">Event</option></select></label>
            {form.kind === 'metric'
              ? <label className="text-xs">Metric<select className={field} value={form.metric} onChange={set('metric')}>{METRICS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
              : <label className="text-xs">Event<select className={field} value={form.event_type} onChange={set('event_type')}>{EVENTS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>}
            {form.kind === 'metric' && <>
              <label className="text-xs">Condition<select className={field} value={form.condition} onChange={set('condition')}>{Object.entries(COND).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
              <label className="text-xs">Threshold<input type="number" step="any" className={field} value={form.threshold} onChange={set('threshold')} /></label>
              <label className="text-xs">Evaluation window (s)<input type="number" min="30" className={field} value={form.window_s} onChange={set('window_s')} /></label>
            </>}
            <label className="text-xs">Severity<select className={field} value={form.severity} onChange={set('severity')}><option value="info">Info</option><option value="warning">Warning</option><option value="critical">Critical</option></select></label>
            <label className="text-xs">Cooldown (s)<input type="number" min="0" className={field} value={form.cooldown_s} onChange={set('cooldown_s')} /></label>
            {isOperator && !form.id && <label className="text-xs">Scope<select className={field} value={form.scope} onChange={set('scope')}><option value="tenant">This tenant</option><option value="platform">Platform-wide</option></select></label>}
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={form.enabled} onChange={set('enabled')} />Enabled</label>
            <div className="sm:col-span-2"><ErrorBox error={err} /></div>
          </div>
        )}
      </Modal>
      <ConfirmationDialog open={!!del} title="Delete alert rule" tone="danger" busy={busy} onCancel={() => setDel(null)} onConfirm={remove} confirmLabel="Delete"
        message={`"${del?.name}" will stop evaluating; its open alerts are resolved automatically. Alert history is kept.`} />
    </div>
  )
}
