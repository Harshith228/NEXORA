import { useCallback, useEffect, useState } from 'react'
import { AlertTriangle, CheckCircle2, Link2, Lock, ShieldCheck, XCircle } from 'lucide-react'
import { EmptyState, ErrorState, MetricCard, PageHeader, RefreshButton, Reveal } from '../components/ds'
import { Card } from '../components/ui'

// The customer agent's own local panel (collector/egress_panel.py), reached through THIS app's dev proxy (/agent)
// on the customer network. Nothing here goes through the SaaS; raw lines are shown locally only.
async function agent(path, signal) {
  const res = await fetch(`/agent${path}`, { signal })
  if (!res.ok) throw Object.assign(new Error(`agent responded ${res.status}`), { status: res.status })
  return res.json()
}

function useAgent(path, interval = 4000) {
  const [state, setState] = useState({ data: null, error: null, loading: true })
  const load = useCallback(async (signal) => {
    try { const data = await agent(path, signal); setState({ data, error: null, loading: false }) }
    catch (e) { if (e.name !== 'AbortError') setState((s) => ({ data: s.data, error: e, loading: false })) }
  }, [path])
  useEffect(() => {
    const ctl = new AbortController()
    load(ctl.signal)
    const id = setInterval(() => load(ctl.signal), interval)
    return () => { ctl.abort(); clearInterval(id) }
  }, [load, interval])
  return { ...state, refresh: () => load() }
}

export default function AgentPage() {
  const counters = useAgent('/api/counters')
  const summary = useAgent('/api/saas/summary')
  const chain = useAgent('/api/chain')
  const verify = useAgent('/api/saas/verify-latest?n=10', 8000)
  const payloads = useAgent('/api/payloads')
  const proof = useAgent('/api/proof', 8000)
  if (counters.error && !counters.data) {
    return (
      <div>
        <PageHeader title="Customer agent" />
        <ErrorState error={{ message: 'The collector agent is not reachable on this network. Start it in the customer environment (python collector.py and python egress_panel.py) — this page talks to it directly, never through the SaaS.' }} onRetry={counters.refresh} />
      </div>
    )
  }
  const c = counters.data || {}
  const s = summary.data || {}
  const v = verify.data
  return (
    <div className="space-y-4">
      <PageHeader title="Customer agent"
        description="Live view of the collector running in your environment. Delivery numbers are as acknowledged by the SaaS; raw lines are visible only here."
        actions={<RefreshButton onClick={() => { counters.refresh(); summary.refresh(); verify.refresh() }} loading={counters.loading} />} />
      <Reveal className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <MetricCard label="Enrollment" value={s.enrolled ? 'enrolled' : 'not enrolled'} hint={s.collector_id} tone={s.enrolled ? 'ok' : 'warn'} />
        <MetricCard label="Delivered (SaaS ack)" value={s.delivered} tone="ok" />
        <MetricCard label="Duplicates" value={s.duplicate} />
        <MetricCard label="Rejected by SaaS" value={s.rejected} tone={s.rejected ? 'warn' : undefined} />
        <MetricCard label="Blocked locally" value={s.blocked} hint="policy / contract / secret scan" />
        <MetricCard label="Queue depth" value={c.queue_depth} hint={c.online_state} tone={c.online ? 'ok' : 'warn'} />
      </Reveal>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Integrity" subtitle="Local hash chain over every egress decision">
          <div className="flex flex-wrap items-center gap-3 text-sm">
            {chain.data?.valid ? <span className="flex items-center gap-1 text-good"><Link2 size={15} />hash chain VALID</span>
              : <span className="flex items-center gap-1 text-crit"><XCircle size={15} />hash chain BROKEN</span>}
            <span className="text-muted">Reconcile: {s.reconcile ? <>{s.reconcile.missing} missing of {s.reconcile.checked} checked ({s.reconcile.at})</> : 'not run yet'}</span>
          </div>
        </Card>
        <Card title="SaaS received-hash check" subtitle="SHA-256 the SaaS reports it stored vs. the bytes this agent sent">
          {!v ? <p className="text-sm text-muted">Checking…</p> : !v.available ? <p className="text-sm text-warn">Unavailable: {v.reason}</p> : (
            <div className="space-y-2">
              <p className="flex items-center gap-2 text-sm">{v.mismatched === 0 && v.not_found === 0
                ? <CheckCircle2 size={16} className="text-good" /> : <AlertTriangle size={16} className="text-warn" />}
              {v.matched} of {v.checked} latest payloads match byte-for-byte</p>
              <ul className="max-h-40 space-y-1 overflow-auto text-[11px]">
                {v.results.map((r) => <li key={r.event_id} className="mono flex justify-between gap-2"><span className="truncate">{r.event_id}</span>
                  <span className={r.result === 'match' ? 'text-good' : 'text-crit'}>{r.result}</span></li>)}
              </ul>
            </div>)}
        </Card>
      </div>
      <Card title="Latest egress decisions" subtitle="What left (or was blocked) — dropped fields and redaction rule ids, no raw values">
        {!payloads.data?.payloads?.length ? <EmptyState title="Nothing processed yet" /> : (
          <ul className="space-y-2">
            {payloads.data.payloads.slice(0, 10).map((p) => (
              <li key={p.seq} className="rounded-lg border border-line p-2 text-xs">
                <div className="flex flex-wrap items-center gap-2"><span className="chip">#{p.seq}</span><b>{p.status}</b><span className="mono text-muted">{p.ts_utc}</span>
                  {p.payload?.event?.type && <span className="chip">{p.payload.event.type}</span>}
                  {(p.redactions || []).map((r) => <span key={r} className="chip bg-warn/15 text-warn">{r}</span>)}</div>
                {p.dropped_fields?.length > 0 && <div className="mt-1 text-muted">dropped: {p.dropped_fields.map((d) => `${d.field} (${d.reason})`).join(', ')}</div>}
              </li>))}
          </ul>)}
      </Card>
      <Card title="Redaction proof" subtitle={<span className="flex items-center gap-1"><Lock size={12} />Raw lines are LOCAL ONLY — never sent, never visible in the SaaS</span>}>
        {!proof.data?.proofs?.length ? <EmptyState title="No secrets redacted yet" Icon={ShieldCheck} /> : (
          <ul className="space-y-3">
            {proof.data.proofs.slice(0, 5).map((p) => (
              <li key={p.payload_id} className="grid gap-2 md:grid-cols-2">
                <div className="rounded-lg border border-crit/40 p-2 text-xs"><div className="label text-crit">{p.raw_line_label}</div><pre className="mono whitespace-pre-wrap break-all">{p.raw_line}</pre></div>
                <div className="rounded-lg border border-good/40 p-2 text-xs"><div className="label text-good">redacted locally</div><pre className="mono whitespace-pre-wrap break-all">{p.redacted_line}</pre></div>
              </li>))}
          </ul>)}
      </Card>
    </div>
  )
}
