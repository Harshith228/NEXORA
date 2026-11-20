import { useMemo, useState } from 'react'
import { motion } from 'framer-motion'
import { CartesianGrid, ComposedChart, Legend, Line, ReferenceArea, ReferenceLine, ResponsiveContainer, Scatter, Tooltip, XAxis, YAxis } from 'recharts'
import { api } from '../services/api'
import { CHART, useTheme } from '../services/theme'
import { usePoll } from '../hooks/usePoll'
import { EmptyState, ErrorState, useTimeRange } from './ds'
import { fmtVal } from './ui'
import { RES_LABEL, ZoomControls, fmtRange, tickFormatter, tooltipTime, useChartZoom, useEntryAnimation } from './chartZoom'

// live charts refresh quickly; long windows use coarse buckets that change slowly
export const pollFor = (minutes) => (minutes <= 60 ? 3000 : minutes <= 1440 ? 30000 : 120000)
const fmtDur = (min) => (min < 60 ? `${min} min` : min < 1440 ? `${+(min / 60).toFixed(1)} h` : `${+(min / 1440).toFixed(1)} d`)

/**
 * ChartCard — time series of one metric from GET /metrics/history (1 min .. 30 days).
 * One line per pseudonymous source (colour follows the source position), optional threshold reference lines and
 * anomaly markers. Drag across the plot to zoom; arrows page to older / newer data on the server.
 */
export default function ChartCard({ metric, title, minutes: fixedMinutes, sourceId, height = 200, interval,
  thresholds, showAnomalies = true, onSourceClick }) {
  const [theme] = useTheme()
  const c = CHART[theme] || CHART.dark
  const { minutes: globalMinutes } = useTimeRange()
  const minutes = fixedMinutes || globalMinutes
  const [before, setBefore] = useState(null)                     // null = live; else window ends at this ms
  const [rangeKey, setRangeKey] = useState(`${minutes}`)
  if (rangeKey !== `${minutes}`) { setRangeKey(`${minutes}`); setBefore(null) }   // new global range -> back to live
  const q = `/metrics/history?metric=${metric}&minutes=${minutes}${sourceId ? `&source_id=${sourceId}` : ''}${before ? `&before=${before}` : ''}`
  const { data, error, loading } = usePoll((signal) => api(q, { signal, expect: 'object' }),
    before ? 3600000 : (interval || pollFor(minutes)), [q])
  const sources = useMemo(() => (data?.sources || []).slice().sort((a, b) => a.source_id.localeCompare(b.source_id)), [data])
  const unit = data?.unit
  const z = useChartZoom(data?.points, q)
  const animate = useEntryAnimation(`${q}|${z.domain?.join('-') || ''}`)
  const label = (id) => { const s = sources.find((x) => x.source_id === id); return s ? `${id.slice(4, 10)} · ${s.role}` : id }
  const anomalyPts = useMemo(() => {
    if (!showAnomalies || !z.visible) return []
    const out = []
    for (const p of z.visible) for (const sid of p._anomalous || []) if (p[sid] != null) out.push({ t: p.t, v: p[sid], sid })
    return out
  }, [z.visible, showAnomalies])
  const latest = data?.points?.length ? data.points[data.points.length - 1] : null
  const span = z.domain ? z.domain[1] - z.domain[0] : (data ? data.end - data.start : minutes * 60e3)
  const historyGap = data?.data_from && data.data_from > data.start + Math.max(60e3, (data.bucket_seconds || 1) * 2000)
  const step = minutes * 60e3

  return (
    <motion.section className="card p-4" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.25 }}>
      <header className="mb-2 flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold">{title || data?.label}</h3>
          <p className="text-xs text-muted">
            {data ? <>{unit} · {z.domain ? <>zoomed: {fmtRange(z.domain[0], z.domain[1])}</> : before ? fmtRange(data.start, data.end) : `last ${fmtDur(data.minutes)}`}
              {data.resolution !== 'raw' && <> · {RES_LABEL[data.resolution] || `${data.resolution} means`}</>}
              {anomalyPts.length ? ` · ${anomalyPts.length} anomalous point(s)` : ''}</> : 'loading…'}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {before && <button className="chip ring-1 ring-accent" onClick={() => setBefore(null)} title="Return to live data">● back to live</button>}
          {latest && sources.length === 1 && !before && <span className="text-sm font-semibold tabular-nums">{fmtVal(latest[sources[0].source_id], unit)}</span>}
          {data?.points?.length > 1 && <ZoomControls z={z} label={title || data?.label}
            onOlder={() => setBefore((data?.end || Date.now()) - step / 2)}
            onNewer={() => setBefore((b) => { const n = (b || Date.now()) + step / 2; return n >= Date.now() - 5000 ? null : n })} canNewer={!!before} />}
        </div>
      </header>
      {error && !data && <ErrorState error={error} />}
      {historyGap && data?.points?.length > 0 && (
        <p className="mb-1 text-[11px] text-warn">Recorded history starts {new Date(data.data_from).toISOString().slice(0, 16).replace('T', ' ')} UTC — nothing was collected before that, so the start of this range is empty.</p>)}
      {loading && !data ? <div className="skeleton" style={{ height }} /> : !data?.points?.length ? (
        <EmptyState title="No data in this range">{data?.data_from && data.data_from > data.end
          ? `Recording for this metric started ${new Date(data.data_from).toISOString().slice(0, 16).replace('T', ' ')} UTC, after this window.`
          : 'Nothing was reported for this window. Collectors may be offline, or the metric is not collected here.'}</EmptyState>
      ) : (
        <div style={{ height }} className="select-none" role="img" aria-label={`${data.label} chart for ${sources.length} source(s), ${fmtRange(data.start, data.end)}`}>
          <ResponsiveContainer>
            <ComposedChart data={z.visible} margin={{ top: 4, right: 8, left: -12, bottom: 0 }} {...z.chartProps}>
              <CartesianGrid stroke={c.grid} strokeDasharray="2 4" vertical={false} />
              <XAxis dataKey="t" type="number" domain={z.xDomain} allowDataOverflow scale="time" tick={{ fill: c.axis, fontSize: 11 }}
                tickFormatter={tickFormatter(span)} stroke={c.grid} minTickGap={40} />
              <YAxis tick={{ fill: c.axis, fontSize: 11 }} stroke={c.grid} width={52}
                domain={unit === '%' && metric !== 'packet_loss_pct' ? [0, 100] : ['auto', 'auto']}
                tickFormatter={(v) => (unit === 'ms' && v >= 1000 ? `${(v / 1000).toFixed(1)}s` : v)} />
              <Tooltip contentStyle={{ background: c.tipBg, border: `1px solid ${c.tipBorder}`, borderRadius: 8, fontSize: 12 }}
                labelStyle={{ color: c.axis }} itemStyle={{ color: c.tipText }} cursor={{ stroke: c.axis, strokeDasharray: '3 3' }}
                labelFormatter={tooltipTime(data.resolution)} isAnimationActive={false}
                formatter={(v, name) => (name === 'anomaly' ? [fmtVal(v, unit), 'anomalous point'] : [fmtVal(v, unit), label(name)])} />
              {sources.length > 1 && <Legend wrapperStyle={{ fontSize: 11, cursor: onSourceClick ? 'pointer' : 'default' }} iconType="plainline"
                onClick={(e) => onSourceClick?.(e.dataKey)}
                formatter={(name) => <span style={{ color: c.legend }}>{name === 'anomaly' ? 'anomaly marker' : label(name)}</span>} />}
              {thresholds && thresholds.map((v, i) => v != null && (
                <ReferenceLine key={i} y={v} stroke={i === 0 ? 'var(--color-warn)' : 'var(--color-crit)'} strokeDasharray="4 4"
                  label={{ value: i === 0 ? 'fair' : 'poor', position: 'insideTopRight', fill: c.axis, fontSize: 10 }} />
              ))}
              {sources.map((s, i) => (
                <Line key={s.source_id} dataKey={s.source_id} stroke={c.series[i % c.series.length]} strokeWidth={2} dot={z.visible.length < 3}
                  isAnimationActive={animate} animationDuration={700} animationEasing="ease-out" connectNulls
                  activeDot={{ r: 5, stroke: c.ring, strokeWidth: 2 }} />
              ))}
              {anomalyPts.length > 0 && <Scatter data={anomalyPts} dataKey="v" name="anomaly" fill="var(--color-crit)" shape="diamond" isAnimationActive={false} legendType="diamond" />}
              {z.sel && <ReferenceArea x1={z.sel.a} x2={z.sel.b} strokeOpacity={0} fill={c.series[0]} fillOpacity={0.12} />}
            </ComposedChart>
          </ResponsiveContainer>
        </div>
      )}
    </motion.section>
  )
}
