import { useMemo, useState } from 'react'
import { Ban, CheckCircle2, Cpu, KeyRound, Plus, Server, ShieldOff, XCircle } from 'lucide-react'
import { api, session } from '../services/api'
import { usePoll } from '../hooks/usePoll'
import DataTable from '../components/DataTable'
import { Drawer, EmptyState, KV, MetricCard, Modal, PageHeader, RefreshButton, Reveal, SearchInput, StatusIndicator, Tabs } from '../components/ds'
import { useToast } from '../components/Toast'
import { Card, HealthBadge, Spinner, fmtDateTime } from '../components/ui'
import { EnrollmentTokenForm, StateChip } from '../components/admin'

const IND = { online: 'ok', degraded: 'warn', offline: 'crit', registered: 'idle', revoked: 'crit' }
const since = (iso) => {
  if (!iso) return 'never'
  const s = (Date.now() - new Date(iso).getTime()) / 1000
  return s < 60 ? `${Math.max(0, Math.round(s))}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : s < 86400 ? `${Math.round(s / 3600)}h ago` : `${Math.round(s / 86400)}d ago`
}

export default function Devices() {
  const perms = session.user?.permissions || []
  const canCollectors = perms.includes('collectors:manage')
  const canTokens = perms.includes('enrollment:manage')
  const { push } = useToast()
  const [tab, setTab] = useState('collectors')
  const [q, setQ] = useState('')
  const [newToken, setNewToken] = useState(false)
  const [selected, setSelected] = useState(null)
  const [revoke, setRevoke] = useState(null)      // { kind: 'collector'|'token', row }
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const cols = usePoll((signal) => (canCollectors ? api('/admin/collectors', { signal, expect: 'array' }) : Promise.resolve([])), 5000)
  const toks = usePoll((signal) => (canTokens ? api('/admin/enrollment-tokens', { signal, expect: 'array' }) : Promise.resolve([])), 10000)
  const regs = usePoll((signal) => (selected ? api(`/admin/collectors/${selected}/registrations`, { signal, expect: 'array' }) : Promise.resolve(null)), 15000, [selected])

  const collectors = useMemo(() => (cols.data || []).filter((c) => !q || `${c.id} ${c.environment || ''} ${c.version} ${c.fleet_status}`.toLowerCase().includes(q.toLowerCase())), [cols.data, q])
  const tokens = useMemo(() => (toks.data || []).filter((t) => !q || `${t.id} ${t.description || ''} ${t.environment || ''} ${t.state}`.toLowerCase().includes(q.toLowerCase())), [toks.data, q])
  if (!canCollectors) return <div><PageHeader title="Devices & Enrollment" /><EmptyState title="Administrators only" Icon={Server}>Device enrollment is managed by your organisation's administrators.</EmptyState></div>

  const all = cols.data || []
  const sel = all.find((c) => c.id === selected)

  async function doRevoke() {
    setBusy(true)
    try {
      if (revoke.kind === 'collector') await api(`/admin/collectors/${revoke.row.id}/revoke`, { method: 'POST', body: { reason } })
      else await api(`/admin/enrollment-tokens/${revoke.row.id}/revoke`, { method: 'POST' })
      push({ title: revoke.kind === 'collector' ? 'Collector credential revoked' : 'Enrollment token revoked', message: revoke.row.id, tone: 'success' })
      setRevoke(null); setReason(''); cols.refresh(); toks.refresh()
    } catch (e) { push({ title: 'Revocation failed', message: e.message, tone: 'error' }) } finally { setBusy(false) }
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Devices & Enrollment"
        description="Collectors are devices, not people: each one enrolls with an expiring enrollment token and receives its own credential, which you can revoke at any time. No user account is ever created for a device."
        actions={<><RefreshButton onClick={() => { cols.refresh(); toks.refresh() }} loading={cols.loading} />{canTokens && <button className="btn btn-primary" onClick={() => setNewToken(true)}><Plus size={14} />New enrollment token</button>}</>} />
      <Reveal className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <MetricCard label="Registered devices" value={all.length} Icon={Server} />
        <MetricCard label="Online" value={all.filter((c) => ['online', 'degraded'].includes(c.fleet_status)).length} Icon={CheckCircle2} tone="ok" />
        <MetricCard label="Revoked" value={all.filter((c) => c.fleet_status === 'revoked').length} Icon={ShieldOff} />
        <MetricCard label="Active enrollment tokens" value={(toks.data || []).filter((t) => t.state === 'active').length} Icon={KeyRound} onClick={() => setTab('tokens')} />
      </Reveal>
      <Card>
        <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
          <Tabs value={tab} onChange={setTab} tabs={[{ value: 'collectors', label: 'Collectors', count: all.length }, ...(canTokens ? [{ value: 'tokens', label: 'Enrollment tokens', count: (toks.data || []).length }] : [])]} />
          <SearchInput value={q} onChange={setQ} placeholder="Search id, environment, state…" label="Search" />
        </div>
        {tab === 'collectors' ? (
          <DataTable rows={collectors} loading={cols.loading} error={cols.error} onRetry={cols.refresh} rowKey={(r) => r.id} onRowClick={(r) => setSelected(r.id)}
            empty="No collectors have enrolled yet. Generate an enrollment token and configure it on the collector host."
            columns={[
              { key: 'id', header: 'Collector ID', render: (r) => <span className="mono text-xs font-medium">{r.id}</span> },
              { key: 'fleet_status', header: 'Status', render: (r) => <StatusIndicator state={IND[r.fleet_status] || 'idle'} label={r.fleet_status} pulse={r.fleet_status === 'online'} /> },
              { key: 'health_state', header: 'Health', render: (r) => r.fleet_status === 'revoked' ? <span className="text-xs text-muted">—</span> : <HealthBadge state={r.health_state} /> },
              { key: 'environment', header: 'Environment', render: (r) => r.environment ? <span className="chip">{r.environment}</span> : <span className="text-xs text-muted">unlabelled</span> },
              { key: 'last_heartbeat_at', header: 'Last heartbeat', render: (r) => <span className="text-xs" title={fmtDateTime(r.last_heartbeat_at)}>{since(r.last_heartbeat_at)}</span> },
              { key: 'registered_at', header: 'Registered', render: (r) => <span className="mono text-xs">{fmtDateTime(r.registered_at).slice(0, 10)}</span> },
              { key: 'version', header: 'Version', render: (r) => <span className="mono text-xs">{r.version || '—'}</span> },
              { key: 'sources', header: 'Sources', align: 'right' },
              { key: 'actions', header: '', sortable: false, render: (r) => r.fleet_status === 'revoked' ? <span className="text-[11px] text-muted">revoked</span> : (
                <button className="btn" aria-label={`Revoke ${r.id}`} title="Revoke credential" onClick={(e) => { e.stopPropagation(); setRevoke({ kind: 'collector', row: r }) }}><Ban size={13} /></button>) },
            ]} />
        ) : (
          <DataTable rows={tokens} loading={toks.loading} error={toks.error} onRetry={toks.refresh} rowKey={(r) => r.id} empty="No enrollment tokens yet."
            columns={[
              { key: 'id', header: 'Token', render: (r) => <div><span className="mono text-xs font-medium">{r.id}</span>{r.description && <div className="text-[11px] text-muted">{r.description}</div>}</div> },
              { key: 'state', header: 'State', render: (r) => <StateChip state={r.state} /> },
              { key: 'environment', header: 'Environment', render: (r) => r.environment ? <span className="chip">{r.environment}</span> : <span className="text-xs text-muted">—</span> },
              { key: 'uses', header: 'Used', align: 'right', render: (r) => `${r.uses}/${r.max_uses ?? '∞'}` },
              { key: 'expires_at', header: 'Expires', render: (r) => <span className="mono text-xs">{r.expires_at ? fmtDateTime(r.expires_at) : 'never'}</span> },
              { key: 'created_by', header: 'Created by', render: (r) => <span className="text-xs">{r.created_by || '—'}<div className="mono text-[11px] text-muted">{fmtDateTime(r.created_at)}</div></span> },
              { key: 'last_used_at', header: 'Last used', render: (r) => <span className="mono text-xs">{fmtDateTime(r.last_used_at)}</span> },
              { key: 'actions', header: '', sortable: false, render: (r) => r.state === 'active' ? <button className="btn" aria-label={`Revoke token ${r.id}`} title="Revoke token" onClick={() => setRevoke({ kind: 'token', row: r })}><XCircle size={13} /></button> : null },
            ]} />
        )}
      </Card>

      <Drawer open={!!sel} onClose={() => setSelected(null)} title={sel?.id || ''} subtitle="Device identity — authenticates with its own collector credential">
        {sel && (
          <div className="space-y-4">
            <KV items={[
              ['Status', sel.fleet_status], ['Health', sel.health_state], ['Environment', sel.environment || 'unlabelled'], ['Version', sel.version || '—'],
              ['Registered', fmtDateTime(sel.registered_at)], ['Last heartbeat', fmtDateTime(sel.last_heartbeat_at)],
              ['Credential version', sel.credential_version ?? '—'], ['Credential issued', fmtDateTime(sel.credential_issued_at)],
              ['Enrolled with token', sel.enrollment_token_id || '—'], ['Monitored sources', sel.sources ?? '—'],
              ...(sel.revoked_at ? [['Revoked', `${fmtDateTime(sel.revoked_at)} by ${sel.revoked_by}`], ['Reason', sel.revocation_reason || '—']] : []),
            ]} />
            {sel.health_reasons?.length > 0 && <div className="text-xs text-muted">{sel.health_reasons.join(' · ')}</div>}
            <div>
              <div className="label mb-2">Enrollment & credential history</div>
              {!regs.data ? <Spinner /> : !regs.data.length ? <p className="text-xs text-muted">No history.</p> : (
                <ol className="space-y-2 border-l border-line pl-4">
                  {regs.data.slice().reverse().map((g, i) => (
                    <li key={i} className="relative text-xs">
                      <span className={`absolute -left-[21px] top-1 h-2 w-2 rounded-full ${g.action === 'rejected' || g.action === 'revoked' ? 'bg-crit' : 'bg-accent'}`} aria-hidden />
                      <div><b className="capitalize">{g.action.replace('_', ' ')}</b> <span className="mono text-muted">{fmtDateTime(g.at)}</span></div>
                      <div className="text-muted">{g.actor}{g.enrollment_token_id ? ` · token ${g.enrollment_token_id}` : ''}{g.credential_version ? ` · credential v${g.credential_version}` : ''}{g.detail?.reason ? ` · ${g.detail.reason}` : ''}</div>
                    </li>))}
                </ol>)}
            </div>
            {sel.fleet_status !== 'revoked' && <button className="btn text-crit" onClick={() => setRevoke({ kind: 'collector', row: sel })}><Ban size={14} />Revoke credential</button>}
          </div>)}
      </Drawer>

      <Modal open={newToken} onClose={() => { setNewToken(false); toks.refresh() }} title="New enrollment token" width={580}
        footer={<button className="btn" onClick={() => { setNewToken(false); toks.refresh() }}>Close</button>}>
        {newToken && <EnrollmentTokenForm onCreated={() => toks.refresh()} />}
      </Modal>

      <Modal open={!!revoke} onClose={() => setRevoke(null)} title={revoke?.kind === 'collector' ? `Revoke collector ${revoke?.row.id}` : `Revoke token ${revoke?.row.id}`}
        footer={<><button className="btn" onClick={() => setRevoke(null)}>Cancel</button><button className="btn btn-primary" onClick={doRevoke} disabled={busy}>{busy ? <Spinner /> : <Ban size={14} />}Revoke</button></>}>
        {revoke?.kind === 'collector' ? (
          <div className="space-y-3 text-sm">
            <p>The collector's credential stops working <b>immediately</b>: further telemetry and heartbeats are rejected. Data already received is kept. To bring it back, enroll it again with a <b>new</b> token.</p>
            <label className="block text-xs">Reason (recorded in the audit log)<input className="input mt-1" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={200} placeholder="e.g. host decommissioned" /></label>
          </div>
        ) : <p className="text-sm">The token can no longer enroll collectors. Collectors already enrolled with it keep working.</p>}
      </Modal>
      <p className="flex items-center gap-1.5 text-xs text-muted"><Cpu size={12} aria-hidden />Health and heartbeat are reported by each collector; a collector is offline after 30 s without a heartbeat.</p>
    </div>
  )
}
