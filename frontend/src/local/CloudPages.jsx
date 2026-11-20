import { useState } from 'react'
import { Link } from 'react-router-dom'
import { CheckCircle2, Circle, Loader2, Rocket, Server, ShieldOff, WifiOff } from 'lucide-react'
import { api } from '../services/api'
import { usePoll } from '../hooks/usePoll'
import { EmptyState, MetricCard, PageHeader, RefreshButton, Reveal, StatusIndicator } from '../components/ds'
import { Card, HealthBadge, fmtDateTime } from '../components/ui'
import { EnrollmentTokenForm } from '../components/admin'

const IND = { online: 'ok', degraded: 'warn', offline: 'crit', registered: 'idle', revoked: 'crit' }
const ago = (iso) => {
  if (!iso) return 'never'
  const s = (Date.now() - new Date(iso).getTime()) / 1000
  return s < 60 ? `${Math.max(0, Math.round(s))}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`
}

/** Collector overview: this organisation's registered collectors as the SaaS sees them (metadata only). */
export function Overview() {
  const cols = usePoll((signal) => api('/admin/collectors', { signal, expect: 'array' }), 5000)
  const all = cols.data || []
  const online = all.filter((c) => ['online', 'degraded'].includes(c.fleet_status)).length
  return (
    <div className="space-y-4">
      <PageHeader title="Collectors" description="Collectors registered for your organisation. Collectors are devices with their own credentials — never user accounts."
        actions={<><RefreshButton onClick={cols.refresh} loading={cols.loading} /><Link className="btn btn-primary" to="/onboarding"><Rocket size={14} />Onboard a collector</Link></>} />
      <Reveal className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <MetricCard label="Registered" value={all.length} Icon={Server} />
        <MetricCard label="Online" value={online} tone="ok" />
        <MetricCard label="Offline" value={all.filter((c) => c.fleet_status === 'offline').length} Icon={WifiOff} tone={all.some((c) => c.fleet_status === 'offline') ? 'warn' : undefined} />
        <MetricCard label="Revoked" value={all.filter((c) => c.fleet_status === 'revoked').length} Icon={ShieldOff} />
      </Reveal>
      {!cols.loading && !all.length ? (
        <Card><EmptyState title="No collector registered yet" Icon={Rocket}>Start with <Link className="underline" to="/onboarding">Onboard a collector</Link>: generate an enrollment token, install the collector in your environment and it appears here automatically.</EmptyState></Card>
      ) : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {all.map((c) => (
            <Card key={c.id}>
              <div className="flex items-center justify-between gap-2">
                <span className="mono text-sm font-semibold">{c.id}</span>
                <StatusIndicator state={IND[c.fleet_status] || 'idle'} label={c.fleet_status} pulse={c.fleet_status === 'online'} />
              </div>
              <div className="mt-2 grid grid-cols-2 gap-1 text-xs text-muted">
                <span>Health</span><span>{c.fleet_status === 'revoked' ? '—' : <HealthBadge state={c.health_state} />}</span>
                <span>Environment</span><span>{c.environment || 'unlabelled'}</span>
                <span>Last heartbeat</span><span title={fmtDateTime(c.last_heartbeat_at)}>{ago(c.last_heartbeat_at)}</span>
                <span>Registered</span><span className="mono">{fmtDateTime(c.registered_at).slice(0, 16)}</span>
                <span>Version</span><span className="mono">{c.version || '—'}</span>
                <span>Monitored sources</span><span>{c.sources ?? '—'}</span>
              </div>
            </Card>))}
        </div>
      )}
    </div>
  )
}

const STEPS = ['Prepare the environment', 'Generate an enrollment token', 'Install & configure', 'Registration']

/** Guided collector onboarding: token -> install -> live registration check. */
export function OnboardCollector() {
  const [token, setToken] = useState(null)
  const cols = usePoll((signal) => (token ? api('/admin/collectors', { signal, expect: 'array' }) : Promise.resolve([])), 3000, [token?.id])
  // the SaaS records which enrollment token each collector used: match on it (no guessing by name or time)
  const registered = (cols.data || []).find((c) => token && c.enrollment_token_id === token.id)
  const step = !token ? 1 : !registered ? 3 : 4
  return (
    <div className="space-y-4">
      <PageHeader title="Onboard a collector" description="The collector runs inside your environment. It enrolls once with an expiring, single-use token and then authenticates with its own credential over HTTPS." />
      <ol className="grid gap-2 sm:grid-cols-4" aria-label="Onboarding progress">
        {STEPS.map((s, i) => (
          <li key={s} className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs ${i < step ? 'border-good/40 text-good' : i === step ? 'border-accent text-text' : 'border-line text-muted'}`}>
            {i < step ? <CheckCircle2 size={14} aria-hidden /> : i === step ? <Loader2 size={14} className="animate-spin" aria-hidden /> : <Circle size={14} aria-hidden />}{s}
          </li>))}
      </ol>
      <Card title="1 · Prepare the environment">
        <ul className="list-disc space-y-1 pl-5 text-sm text-muted">
          <li>A host inside your network with Python 3.11+ that can reach the NEXORA SaaS over HTTPS (port 8443).</li>
          <li>The NEXORA CA certificate (<span className="mono">certificates/ca.pem</span>) — the collector verifies the server with it (TLS 1.2+).</li>
          <li>Read-only access to what you want monitored: application health endpoints and a read-only PostgreSQL role (see <span className="mono">docs/CUSTOMER_ENV_INTERFACE.md</span>).</li>
          <li>Raw logs, secrets and hostnames stay on this host; only approved metadata leaves.</li>
        </ul>
      </Card>
      <Card title="2 · Generate an enrollment token" subtitle="Single use by default; expires automatically; revocable from Devices & enrollment.">
        <EnrollmentTokenForm flavor="agent" onCreated={setToken} />
      </Card>
      <Card title="3 · Install & configure the collector">
        <pre className="mono overflow-x-auto rounded-lg border border-line bg-bg p-3 text-xs">{`cd collector
python -m pip install -r requirements.txt
# put the configuration from step 2 into the environment (or collector/.env)
python -m onboarding.onboard          # checks TLS, environment, allow-list preview, enrolls, first heartbeat
python collector.py                    # runs the collector (local proof panel: python egress_panel.py)`}</pre>
      </Card>
      <Card title="4 · Registration" subtitle="Updates automatically as soon as the collector enrolls and sends its first heartbeat.">
        {!token ? <p className="text-sm text-muted">Generate a token first.</p> : !registered ? (
          <p className="flex items-center gap-2 text-sm"><Loader2 size={16} className="animate-spin text-accent" aria-hidden />Waiting for a collector to enroll with token <span className="mono">{token.id}</span>…</p>
        ) : (
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <CheckCircle2 size={18} className="text-good" aria-hidden />
            <span>Collector <span className="mono font-semibold">{registered.id}</span> registered {registered.environment ? `(${registered.environment})` : ''}</span>
            <StatusIndicator state={IND[registered.fleet_status] || 'idle'} label={registered.fleet_status} />
            <span className="text-muted">last heartbeat {ago(registered.last_heartbeat_at)}</span>
            <Link className="btn" to="/agent">Open the local agent view</Link>
          </div>
        )}
      </Card>
    </div>
  )
}
