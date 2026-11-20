import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { BellRing, CheckCheck, Eye, RotateCcw } from 'lucide-react'
import { api, session } from '../services/api'
import { usePoll } from '../hooks/usePoll'
import DataTable from '../components/DataTable'
import { ConfirmationDialog, Drawer, KV, MetricCard, PageHeader, Reveal, RefreshButton, SearchInput, Segmented, Select, StatusIndicator } from '../components/ds'
import { IncidentTimeline } from '../components/domain'
import { useToast } from '../components/Toast'
import { Card, SeverityBadge, fmtDateTime, fmtTime, fmtVal } from '../components/ui'

export const ALERT_STATE = { firing: 'crit', acknowledged: 'info', suppressed: 'idle', resolved: 'ok' }
const can = (p) => (session.user?.permissions || []).includes(p)

export function AlertStatus({ status }) {
  return <StatusIndicator state={ALERT_STATE[status] || 'idle'} label={status} pulse={status === 'firing'} />
}

function useDebounced(v, ms = 300) {
  const [d, setD] = useState(v)
  useEffect(() => { const t = setTimeout(() => setD(v), ms); return () => clearTimeout(t) }, [v, ms])
  return d
}

export default function Alerts() {
  const [params, setParams] = useSearchParams()
  const [status, setStatus] = useState('open')
  const [severity, setSeverity] = useState('')
  const [category, setCategory] = useState('')
  const [q, setQ] = useState('')
  const dq = useDebounced(q)
  const qs = new URLSearchParams({ status, limit: '200', ...(severity && { severity }), ...(category && { category }), ...(dq && { q: dq }) }).toString()
  const list = usePoll((signal) => api(`/alerts?${qs}`, { signal, expect: 'object' }), 5000, [qs])
  const selected = params.get('alert')
  const c = list.data?.counts || {}
  return (
    <div className="space-y-4">
      <PageHeader title="Alert Management" description="Alerts are notifications produced by alert rules. They reference incidents but never create or change them."
        actions={<RefreshButton onClick={list.refresh} />} />
      <Reveal className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <MetricCard label="Firing" value={c.firing ?? 0} tone={c.firing ? 'crit' : 'ok'} pulse={c.firing > 0} Icon={BellRing} onClick={() => setStatus('firing')} />
        <MetricCard label="Acknowledged" value={c.acknowledged ?? 0} tone="info" Icon={Eye} onClick={() => setStatus('acknowledged')} />
        <MetricCard label="Suppressed" value={c.suppressed ?? 0} hint="maintenance windows" onClick={() => setStatus('suppressed')} />
        <MetricCard label="Resolved" value={c.resolved ?? 0} tone="ok" Icon={CheckCheck} onClick={() => setStatus('resolved')} />
      </Reveal>
      <Card>
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <Segmented value={status} onChange={setStatus} label="Status" options={[{ value: 'open', label: 'Open' }, { value: 'firing', label: 'Firing' },
            { value: 'acknowledged', label: 'Acknowledged' }, { value: 'suppressed', label: 'Suppressed' }, { value: 'resolved', label: 'Resolved' }, { value: 'all', label: 'All' }]} />
          <Select label="Severity" value={severity} onChange={setSeverity} options={[{ value: '', label: 'Any' }, { value: 'critical', label: 'Critical' }, { value: 'warning', label: 'Warning' }, { value: 'info', label: 'Info' }]} />
          <Select label="Category" value={category} onChange={setCategory} options={[{ value: '', label: 'Any' }, { value: 'metric', label: 'Metric' }, { value: 'collector', label: 'Collector' }, { value: 'security', label: 'Security' }, { value: 'incident', label: 'Incident' }]} />
          <div className="ml-auto w-full sm:w-64"><SearchInput value={q} onChange={setQ} placeholder="Search id, title, source, incident…" /></div>
        </div>
        <DataTable rows={list.data?.alerts} loading={list.loading} error={list.error} onRetry={list.refresh} rowKey={(r) => r.id}
          onRowClick={(r) => setParams({ alert: r.id })} selectedKey={selected} empty="No alerts match these filters"
          emptyHint="Alerts appear when an enabled alert rule's condition is met."
          columns={[
            { key: 'severity', header: 'Severity', render: (r) => <SeverityBadge severity={r.severity} pulse={r.status === 'firing'} />, sortValue: (r) => ['info', 'warning', 'critical'].indexOf(r.severity) },
            { key: 'title', header: 'Alert', render: (r) => <div><div className="font-medium">{r.title}</div><div className="mono text-[11px] text-muted">{r.id} · {r.rule_name}</div></div> },
            { key: 'status', header: 'Status', render: (r) => <AlertStatus status={r.status} /> },
            { key: 'source_id', header: 'Source', render: (r) => r.source_id ? <span className="mono text-xs">{r.source_id}</span> : <span className="mono text-xs">{r.collector_id || '—'}</span> },
            { key: 'incident_id', header: 'Incident', render: (r) => r.incident_id ? <Link className="mono text-xs underline" to={`/incidents?incident=${r.incident_id}`} onClick={(e) => e.stopPropagation()}>{r.incident_id}</Link> : '—' },
            { key: 'fire_count', header: 'Fired', align: 'right', render: (r) => `${r.fire_count}×` },
            { key: 'last_fired_at', header: 'Last fired', render: (r) => <span className="mono text-xs">{fmtTime(r.last_fired_at)}</span> },
          ]} />
      </Card>
      <AlertDrawer id={selected} onClose={() => setParams({})} onChanged={list.refresh} />
    </div>
  )
}

function AlertDrawer({ id, onClose, onChanged }) {
  const { push } = useToast()
  const d = usePoll((signal) => (id ? api(`/alerts/${id}`, { signal, expect: 'object' }) : Promise.resolve(null)), id ? 5000 : 0, [id])
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const a = d.data && d.data.id === id ? d.data : null
  const timeline = useMemo(() => (a?.history || []).map((h) => ({ at: h.at, type: h.action, text: `${h.action.replace(/_/g, ' ')} by ${h.actor}${h.detail?.reason ? ` — ${h.detail.reason}` : ''}` })), [a])
  async function act(kind) {
    setBusy(true)
    try {
      await api(`/alerts/${id}/${kind}`, { method: 'POST' })
      push({ title: `Alert ${kind === 'acknowledge' ? 'acknowledged' : kind === 'resolve' ? 'resolved' : 'reopened'}`, message: `${id} — recorded in the audit log`, tone: 'success' })
      await d.refresh(); onChanged?.()
    } catch (e) { push({ title: 'Action failed', message: e.message, tone: 'error' }) } finally { setBusy(false); setConfirm(false) }
  }
  const write = can('alerts:write')
  return (
    <Drawer open={!!id} onClose={onClose} title={a ? a.title : 'Alert'} subtitle={a ? `${a.id} · rule ${a.rule_name}` : ''} width={680}
      actions={a && write && <>
        {a.status === 'firing' && <button className="btn" disabled={busy} onClick={() => act('acknowledge')}><Eye size={14} />Acknowledge</button>}
        {a.status !== 'resolved' && <button className="btn btn-primary" disabled={busy} onClick={() => setConfirm(true)}><CheckCheck size={14} />Resolve</button>}
        {a.status === 'resolved' && <button className="btn" disabled={busy} onClick={() => act('reopen')}><RotateCcw size={14} />Reopen</button>}
      </>}>
      {!a ? <div className="skeleton h-40" /> : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-3"><SeverityBadge severity={a.severity} pulse={a.status === 'firing'} /><AlertStatus status={a.status} /><span className="chip">{a.category}</span></div>
          <p className="text-sm">{a.summary}</p>
          {a.suppressed_reason && <p className="text-xs text-muted">Suppressed: {a.suppressed_reason}</p>}
          <KV cols={3} items={[
            ['Source', a.source_id ? <Link className="mono underline" to={`/infrastructure/${a.source_id}`}>{a.source_id}</Link> : (a.collector_id || '—')],
            ['Incident', a.incident_id ? <Link className="mono underline" to={`/incidents?incident=${a.incident_id}`}>{a.incident_id}</Link> : '—'],
            ['Observed / threshold', a.metric ? `${fmtVal(a.observed_value, a.metric.endsWith('_ms') ? 'ms' : '%')} / ${fmtVal(a.threshold, a.metric.endsWith('_ms') ? 'ms' : '%')}` : '—'],
            ['First fired', fmtDateTime(a.first_fired_at)], ['Last fired', fmtDateTime(a.last_fired_at)], ['Fire count', `${a.fire_count} (reopened ${a.reopened_count}×)`],
            ['Acknowledged', a.acknowledged_at ? `${fmtDateTime(a.acknowledged_at)} by ${a.acknowledged_by}` : '—'],
            ['Resolved', a.resolved_at ? `${fmtDateTime(a.resolved_at)} (${a.resolution})` : '—'], ['Escalated', fmtDateTime(a.escalated_at)],
          ]} />
          <div><div className="label mb-2">History (audit trail)</div><IncidentTimeline items={timeline} /></div>
          <div>
            <div className="label mb-2">Notification deliveries</div>
            <DataTable rows={a.deliveries} rowKey={(r) => r.id} dense empty="No deliveries for this alert"
              columns={[{ key: 'channel_kind', header: 'Channel' }, { key: 'event', header: 'Event' },
                { key: 'status', header: 'Status', render: (r) => <span className={r.status === 'delivered' ? 'text-good' : r.status === 'failed' ? 'text-crit' : 'text-muted'}>{r.status}</span> },
                { key: 'attempts', header: 'Attempts', align: 'right' }, { key: 'delivered_at', header: 'Delivered', render: (r) => fmtTime(r.delivered_at) },
                { key: 'last_error', header: 'Last error', render: (r) => <span className="text-xs text-muted">{r.last_error || '—'}</span> }]} />
          </div>
        </div>
      )}
      <ConfirmationDialog open={confirm} title="Resolve alert" busy={busy} onCancel={() => setConfirm(false)} onConfirm={() => act('resolve')}
        message="If the condition is still true, the alert stays closed for the rule's cooldown and fires again as a new alert afterwards." confirmLabel="Resolve" />
    </Drawer>
  )
}
