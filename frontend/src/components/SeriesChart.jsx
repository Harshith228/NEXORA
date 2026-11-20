import { CartesianGrid, ComposedChart, Legend, Line, ReferenceArea, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { CHART, useTheme } from '../services/theme'
import { EmptyState } from './ds'
import { fmtVal } from './ui'
import { ZoomControls, fmtRange, tickFormatter, tooltipTime, useChartZoom, useEntryAnimation } from './chartZoom'

/**
 * SeriesChart — presentational multi-series line chart for data the caller already fetched (same conventions as
 * ChartCard). Series colours follow a fixed categorical order (by series position); an optional reference series
 * (e.g. the fleet average) is a neutral dashed line. Drag to zoom; buttons zoom / pan / reset.
 * props: points [{t, <key>: value}], series [{key, label}], unit, reference {key, label}, bucket ('minute'|'hour'|'day')
 */
export default function SeriesChart({ points, series, unit, reference, bucket = 'minute', height = 260, title }) {
  const [theme] = useTheme()
  const c = CHART[theme] || CHART.dark
  const key = `${bucket}|${points?.[0]?.t}|${series.map((s) => s.key).join(',')}`
  const z = useChartZoom(points, `${bucket}|${series.length}`)
  const animate = useEntryAnimation(`${key}|${z.domain?.join('-') || ''}`)
  if (!points?.length) return <EmptyState title="No data in this range">Nothing was reported by the selected environments for this period.</EmptyState>
  const labelOf = (k) => (reference && k === reference.key ? reference.label : series.find((s) => s.key === k)?.label || k)
  const span = z.domain ? z.domain[1] - z.domain[0] : points[points.length - 1].t - points[0].t
  const res = bucket === 'day' ? 'day' : bucket === 'hour' ? 'hour' : 'raw'
  return (
    <div>
      <div className="mb-1 flex items-center justify-between gap-2 text-[11px] text-muted">
        <span>{z.domain ? `zoomed: ${fmtRange(z.domain[0], z.domain[1])}` : points.length > 1 ? fmtRange(points[0].t, points[points.length - 1].t) : ''}</span>
        {points.length > 1 && <ZoomControls z={z} label={title} />}
      </div>
      <div style={{ height }} className="select-none" role="img" aria-label={`Trend chart with ${series.length} series`}>
        <ResponsiveContainer>
          <ComposedChart data={z.visible} margin={{ top: 4, right: 8, left: -12, bottom: 0 }} {...z.chartProps}>
            <CartesianGrid stroke={c.grid} strokeDasharray="2 4" vertical={false} />
            <XAxis dataKey="t" type="number" domain={z.xDomain} allowDataOverflow scale="time" tick={{ fill: c.axis, fontSize: 11 }}
              tickFormatter={tickFormatter(span)} stroke={c.grid} minTickGap={48} />
            <YAxis tick={{ fill: c.axis, fontSize: 11 }} stroke={c.grid} width={52}
              tickFormatter={(v) => (unit === 'ms' && v >= 1000 ? `${(v / 1000).toFixed(1)}s` : v)} />
            <Tooltip contentStyle={{ background: c.tipBg, border: `1px solid ${c.tipBorder}`, borderRadius: 8, fontSize: 12 }}
              labelStyle={{ color: c.axis }} itemStyle={{ color: c.tipText }} cursor={{ stroke: c.axis, strokeDasharray: '3 3' }}
              labelFormatter={tooltipTime(res)} isAnimationActive={false}
              formatter={(v, k) => [fmtVal(v, unit), labelOf(k)]} />
            <Legend wrapperStyle={{ fontSize: 11 }} iconType="plainline" formatter={(k) => <span style={{ color: c.legend }}>{labelOf(k)}</span>} />
            {series.map((s, i) => (
              <Line key={s.key} dataKey={s.key} stroke={c.series[i % c.series.length]} strokeWidth={2} dot={z.visible.length < 3}
                isAnimationActive={animate} animationDuration={700} animationEasing="ease-out" connectNulls
                activeDot={{ r: 5, stroke: c.ring, strokeWidth: 2 }} />
            ))}
            {reference && <Line dataKey={reference.key} stroke={c.legend} strokeWidth={2} strokeDasharray="5 4" dot={false}
              isAnimationActive={animate} animationDuration={700} connectNulls />}
            {z.sel && <ReferenceArea x1={z.sel.a} x2={z.sel.b} strokeOpacity={0} fill={c.series[0]} fillOpacity={0.12} />}
          </ComposedChart>
        </ResponsiveContainer>
      </div>
    </div>
  )
}
