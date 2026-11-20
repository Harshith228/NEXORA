import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Activity, ArrowDownToLine, Building2, CloudOff, Gauge, Server, ShieldCheck, Siren } from 'lucide-react'
import { api, session } from '../services/api'
import { usePoll } from '../hooks/usePoll'
import DataTable from '../components/DataTable'
import SeriesChart from '../components/SeriesChart'
import { EmptyState, ErrorState, LoadingSkeleton, MetricCard, PageHeader, Reveal, RefreshButton, Segmented, Select } from '../components/ds'
import { Card, HEALTH, HealthBadge, fmtVal } from '../components/ui'

const WINDOWS = [{ value: 60, label: '1h' }, { value: 360, label: '6h' }, { value: 1440, label: '24h' },
  { value: 10080, label: '7d' }, { value: 43200, label: '30d' }]
const METRICS = [{ value: 'cpu_pct', label: 'CPU' }, { value: 'mem_pct', label: 'Memory' }, { value: 'disk_pct', label: 'Disk' },
  { value: 'latency_ms', label: 'Latency' }, { value: 'packet_loss_pct', label: 'Packet loss' }]
const SOURCE_LABEL = { raw: 'raw points', rollup_hour: 'hourly rollups', rollup_day: 'daily rollups' }

function qs(f) {
  const p = new URLSearchParams({ minutes: String(f.minutes) })
  if (f.tenant) p.append('tenant_id', f.tenant)
  if (f.region) p.set('region', f.region)
  if (f.environment) p.set('environment', f.environment)
  return p.toString()
}

function Bar({ parts, total }) {
  if (!total) return <span className="text-xs text-muted">—</span>
  return (
    <div className="flex h-2 w-28 gap-[2px] overflow-hidden rounded-full bg-panel-2" aria-hidden>
      {parts.filter((p) => p.n).map((p) => <div key={p.k} style={{ width: `${(p.n / total) * 100}%`, background: p.color }} />)}
    </div>
  )
}

export default function FleetAnalytics() {
  const isOperator = session.user?.role === 'platform_operator'
  const [f, setF] = useState({ minutes: 60, tenant: '', region: '', environment: '' })
  const [metric, setMetric] = useState('cpu_pct')
  const q = qs(f)
  const summary = usePoll((signal) => (isOperator ? api(`/analytics/fleet/summary?${q}`, { signal, expect: 'object' }) : Promise.resolve(null)), 10000, [q])
  const tenants = usePoll((signal) => (isOperator ? api(`/analytics/fleet/tenants?${q}`, { signal, expect: 'object' }) : Promise.resolve(null)), 15000, [q])
  const infra = usePoll((signal) => (isOperator ? api(`/analytics/fleet/infrastructure?${q}`, { signal, expect: 'object' }) : Promise.resolve(null)), 15000, [q])
  const trend = usePoll((signal) => (isOperator ? api(`/analytics/fleet/trends?metric=${metric}&${q}`, { signal, expect: 'object' }) : Promise.resolve(null)), 15000, [q, metric])
  const facets = summary.data?.facets
  const set = (k) => (v) => setF((x) => ({ ...x, [k]: v }))
  const refresh = () => { summary.refresh(); tenants.refresh(); infra.refresh(); trend.refresh() }
  const series = useMemo(() => (trend.data?.series || []).map((s) => ({ key: s.tenant_id, label: s.name })), [trend.data])

  if (!isOperator) {
    return (
      <div>
        <PageHeader title="Fleet Analytics" description="Cross-tenant analytics for NEXORA platform operators." />
        <EmptyState title="Platform operators only" Icon={ShieldCheck}>Your role is scoped to one organisation. Use the Command Center and Collector Fleet pages for your tenant.</EmptyState>
      </div>
    )
  }
  const s = summary.data
  return (
    <div className="space-y-4">
      <PageHeader title="Fleet Analytics"
        description="Combined analytics across every customer environment (platform operator view). Aggregated server-side; long windows use rollups."
        actions={<>
          <Segmented value={f.minutes} onChange={set('minutes')} options={WINDOWS} label="Time window" />
          <RefreshButton onClick={refresh} />
        </>} />
      <div className="card flex flex-wrap items-center gap-3 p-3">
        <Select label="Tenant" value={f.tenant} onChange={set('tenant')}
          options={[{ value: '', label: 'All tenants' }, ...(facets?.tenants || []).map((t) => ({ value: t.id, label: `${t.name}${t.status !== 'active' ? ' (suspended)' : ''}` }))]} />
        <Select label="Region" value={f.region} onChange={set('region')}
          options={[{ value: '', label: 'All regions' }, ...(facets?.regions || []).map((r) => ({ value: r, label: r }))]} />
        <Select label="Environment" value={f.environment} onChange={set('environment')}
          options={[{ value: '', label: 'All environments' }, ...(facets?.environments || []).map((e) => ({ value: e, label: e }))]} />
        {(f.tenant || f.region || f.environment) && <button className="btn" onClick={() => setF((x) => ({ ...x, tenant: '', region: '', environment: '' }))}>Clear filters</button>}
        <span className="ml-auto text-xs text-muted">{infra.data ? `Metrics from ${SOURCE_LABEL[infra.data.data_source]}` : ''}</span>
      </div>

      <ErrorState error={summary.error} onRetry={summary.refresh} />
      {!s ? <LoadingSkeleton rows={2} h={90} /> : s.tenants.total === 0 ? (
        <EmptyState title="No environments match these filters" Icon={Building2}>Clear the filters or onboard a tenant under Settings → tenants.</EmptyState>
      ) : (
        <Reveal className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-8">
          <MetricCard label="Tenants" value={s.tenants.total} Icon={Building2} hint={`${s.sources} sources`} />
          <MetricCard label="Healthy environments" value={s.tenants.healthy_environments} Icon={ShieldCheck} tone={s.tenants.with_issues ? 'warn' : 'ok'}
            hint={`${s.tenants.with_issues} need attention`} />
          <MetricCard label="Collectors" value={s.collectors.total} Icon={Server} hint={`${s.collectors.registered} never reported`} />
          <MetricCard label="Online" value={s.collectors.online} tone="ok" Icon={Activity} />
          <MetricCard label="Degraded" value={s.collectors.degraded} tone={s.collectors.degraded ? 'warn' : undefined} Icon={Gauge} />
          <MetricCard label="Offline" value={s.collectors.offline} tone={s.collectors.offline ? 'crit' : undefined} Icon={CloudOff} pulse={s.collectors.offline > 0} />
          <MetricCard label="Active incidents" value={s.incidents.active} tone={s.incidents.active ? 'warn' : 'ok'} Icon={Siren}
            hint={`${s.incidents.critical} critical`} srStatus={`${s.incidents.critical} critical incidents`} />
          <MetricCard label="Ingestion / min" value={s.ingestion.per_minute} decimals={1} Icon={ArrowDownToLine} tone="info"
            hint={`${s.ingestion.events.toLocaleString()} events in window`} />
        </Reveal>
      )}

      <Card title="Infrastructure analytics" subtitle="Fleet-wide average and maximum over the window (weighted by sample count)">
        <ErrorState error={infra.error} onRetry={infra.refresh} />
        {!infra.data ? <LoadingSkeleton rows={1} h={70} /> : (
          <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
            {METRICS.map((m) => {
              const v = infra.data.fleet[m.value]
              return (
                <button key={m.value} onClick={() => setMetric(m.value)}
                  className={`card-hover rounded-lg border p-3 text-left ${metric === m.value ? 'border-accent bg-accent/5' : 'border-line'}`}>
                  <div className="label">{m.label}</div>
                  <div className="mt-1 text-lg font-semibold tabular-nums">{v.samples ? fmtVal(v.avg, v.unit) : '—'}</div>
                  <div className="text-xs text-muted">max {v.samples ? fmtVal(v.max, v.unit) : '—'} · {v.samples.toLocaleString()} samples</div>
                </button>
              )
            })}
          </div>
        )}
      </Card>

      <Card title={`Historical trend — ${trend.data?.label || ''}`}
        subtitle={trend.data ? `${trend.data.unit} · per-tenant average per ${trend.data.bucket}, dashed = fleet average (${SOURCE_LABEL[trend.data.data_source]})` : 'loading…'}
        actions={<Segmented value={metric} onChange={setMetric} options={METRICS} label="Trend metric" />}>
        <ErrorState error={trend.error} onRetry={trend.refresh} />
        {!trend.data ? <LoadingSkeleton rows={1} h={240} /> : (
          <SeriesChart points={trend.data.points} series={series} unit={trend.data.unit} bucket={trend.data.bucket}
            reference={{ key: 'fleet', label: 'Fleet average' }} />
        )}
      </Card>

      <Card title="Tenant comparison" subtitle="Health, incidents, collector availability, ingestion and performance per environment">
        <DataTable rows={tenants.data?.tenants} loading={tenants.loading} error={tenants.error} onRetry={tenants.refresh}
          rowKey={(r) => r.tenant_id} empty="No environments match these filters"
          initialSort={{ key: 'health', dir: 'desc' }}
          columns={[
            { key: 'name', header: 'Tenant', render: (r) => <div><div className="font-medium">{r.name}</div><div className="mono text-[11px] text-muted">{r.tenant_id}</div></div> },
            { key: 'region', header: 'Region / env', render: (r) => <div className="text-xs">{r.region}<div className="text-muted">{r.environment}{r.status !== 'active' && <span className="ml-1 text-warn">suspended</span>}</div></div> },
            { key: 'health', header: 'Health', sortValue: (r) => ['excellent', 'good', 'fair', 'poor'].indexOf(r.health.state),
              render: (r) => (
                <div className="space-y-1">
                  {r.health.sources ? <HealthBadge state={r.health.state} stale={r.health.stale_sources > 0} /> : <span className="text-xs text-muted">no data</span>}
                  <Bar total={r.health.sources} parts={Object.entries(r.health.distribution).map(([k, n]) => ({ k, n, color: HEALTH[k].color }))} />
                </div>) },
            { key: 'incidents', header: 'Incidents', sortValue: (r) => r.incidents.active * 10 + r.incidents.critical,
              render: (r) => (
                <div className="space-y-1 text-xs">
                  <div><b>{r.incidents.active}</b> active · <span className={r.incidents.critical ? 'text-crit' : ''}>{r.incidents.critical} critical</span></div>
                  <Bar total={r.incidents.active} parts={[{ k: 'c', n: r.incidents.critical, color: 'var(--color-crit)' },
                    { k: 'w', n: r.incidents.warning, color: 'var(--color-warn)' }, { k: 'i', n: r.incidents.info, color: 'var(--color-muted)' }]} />
                </div>) },
            { key: 'collectors', header: 'Collector availability', sortValue: (r) => r.collectors.availability_pct ?? -1,
              render: (r) => (
                <div className="text-xs">
                  <b>{r.collectors.availability_pct == null ? '—' : `${r.collectors.availability_pct}%`}</b>
                  <div className="text-muted">{r.collectors.online} online · {r.collectors.degraded} degraded · {r.collectors.offline} offline / {r.collectors.total}</div>
                </div>) },
            { key: 'ingestion', header: 'Ingestion', align: 'right', sortValue: (r) => r.ingestion.events,
              render: (r) => <div className="text-xs"><b>{r.ingestion.per_minute}</b>/min<div className="text-muted">{r.ingestion.avg_delay_s == null ? '—' : `${r.ingestion.avg_delay_s.toFixed(1)} s avg delay`}</div></div> },
            { key: 'cpu', header: 'CPU', align: 'right', sortValue: (r) => r.performance.cpu_pct ?? -1, render: (r) => fmtVal(r.performance.cpu_pct, '%') },
            { key: 'mem', header: 'Memory', align: 'right', sortValue: (r) => r.performance.mem_pct ?? -1, render: (r) => fmtVal(r.performance.mem_pct, '%') },
            { key: 'lat', header: 'Latency', align: 'right', sortValue: (r) => r.performance.latency_ms ?? -1, render: (r) => fmtVal(r.performance.latency_ms, 'ms') },
            { key: 'loss', header: 'Loss', align: 'right', sortValue: (r) => r.performance.packet_loss_pct ?? -1,
              render: (r) => (r.performance.packet_loss_pct == null ? '—' : `${r.performance.packet_loss_pct.toFixed(2)}%`) },
          ]} />
        <p className="mt-2 text-xs text-muted">Operators can drill into one environment by selecting it in the tenant switcher (top bar) and opening the <Link className="underline" to="/">Command Center</Link>.</p>
      </Card>
    </div>
  )
}
