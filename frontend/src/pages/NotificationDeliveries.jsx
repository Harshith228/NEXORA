import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, session } from '../services/api'
import { usePoll } from '../hooks/usePoll'
import DataTable from '../components/DataTable'
import { EmptyState, PageHeader, RefreshButton, Segmented, Select } from '../components/ds'
import { Card, SeverityBadge, fmtDateTime } from '../components/ui'

const STATUS_CLASS = { delivered: 'text-good', failed: 'text-crit', retrying: 'text-warn', pending: 'text-muted', sending: 'text-info', skipped: 'text-muted' }

export default function NotificationDeliveries() {
  const manage = (session.user?.permissions || []).includes('notifications:manage')
  const isOperator = session.user?.role === 'platform_operator'
  const [scope, setScope] = useState('tenant')
  const [status, setStatus] = useState('')
  const [kind, setKind] = useState('')
  const qs = new URLSearchParams({ scope, limit: '300', ...(status && { status }), ...(kind && { channel_kind: kind }) }).toString()
  const d = usePoll((signal) => (manage ? api(`/notifications/deliveries?${qs}`, { signal, expect: 'object' }) : Promise.resolve(null)), 5000, [qs])
  if (!manage) return <div><PageHeader title="Delivery History" /><EmptyState title="Administrators only">Delivery logs are visible to tenant administrators.</EmptyState></div>
  const counts = d.data?.counts || {}
  return (
    <div className="space-y-4">
      <PageHeader title="Delivery History" description="Every notification attempt. A delivery is marked delivered only after the provider confirmed it (HTTP 2xx / SMTP accepted)."
        actions={<>{isOperator && <Segmented value={scope} onChange={setScope} label="Scope" options={[{ value: 'tenant', label: 'Selected tenant' }, { value: 'platform', label: 'Platform channels' }]} />}<RefreshButton onClick={d.refresh} /></>} />
      <div className="flex flex-wrap gap-2 text-xs">
        {['delivered', 'pending', 'retrying', 'failed', 'skipped'].map((s) => (
          <button key={s} onClick={() => setStatus(status === s ? '' : s)} className={`chip ${status === s ? 'ring-1 ring-accent' : ''}`}>
            <span className={STATUS_CLASS[s]}>{s}</span> <b>{counts[s] || 0}</b></button>))}
      </div>
      <Card actions={<Select label="Channel" value={kind} onChange={setKind} options={[{ value: '', label: 'All' }, { value: 'in_app', label: 'In-app' }, { value: 'email', label: 'Email' }, { value: 'webhook', label: 'Webhook' }]} />}>
        <DataTable rows={d.data?.deliveries} loading={d.loading} error={d.error} onRetry={d.refresh} rowKey={(r) => r.id} empty="No deliveries yet"
          columns={[
            { key: 'created_at', header: 'Created (UTC)', render: (r) => <span className="mono text-xs">{fmtDateTime(r.created_at)}</span> },
            { key: 'channel_kind', header: 'Channel', render: (r) => <div className="text-xs"><span className="chip">{r.channel_kind}</span> {r.channel_name}</div> },
            { key: 'event', header: 'Event' },
            { key: 'severity', header: 'Severity', render: (r) => <SeverityBadge severity={r.severity} /> },
            { key: 'subject', header: 'Subject', render: (r) => <div className="max-w-xs text-xs">{r.subject}{r.alert_id && <div><Link className="mono underline" to={`/alerts?alert=${r.alert_id}`}>{r.alert_id}</Link></div>}</div> },
            { key: 'status', header: 'Status', render: (r) => <span className={`text-xs font-medium ${STATUS_CLASS[r.status]}`}>{r.status}</span> },
            { key: 'attempts', header: 'Attempts', align: 'right', render: (r) => `${r.attempts}/${r.max_attempts}` },
            { key: 'result', header: 'Provider result', sortable: false, render: (r) => <div className="max-w-xs text-xs text-muted">{r.provider_response || r.last_error || '—'}{r.status === 'retrying' && <div>next {fmtDateTime(r.next_attempt_at)}</div>}</div> },
            { key: 'delivered_at', header: 'Delivered', render: (r) => <span className="mono text-xs">{fmtDateTime(r.delivered_at)}</span> },
          ]} />
      </Card>
    </div>
  )
}
