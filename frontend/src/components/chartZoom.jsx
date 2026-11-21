import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useReducedMotion } from 'framer-motion'
import { ChevronLeft, ChevronRight, RotateCcw, ZoomIn, ZoomOut } from 'lucide-react'

// ------------------------------------------------------------------ time formatting (UTC everywhere)
const iso = (t) => new Date(t).toISOString()
export function tickFormatter(spanMs) {
  if (spanMs <= 36 * 3600e3) return (t) => iso(t).slice(11, 16)                       // HH:MM
  if (spanMs <= 8 * 86400e3) return (t) => `${iso(t).slice(5, 10)} ${iso(t).slice(11, 13)}h`
  return (t) => iso(t).slice(5, 10)                                                     // MM-DD
}
export function tooltipTime(resolution) {
  if (resolution === 'day') return (t) => `${iso(t).slice(0, 10)} (daily mean)`
  if (resolution === 'hour') return (t) => `${iso(t).slice(0, 13).replace('T', ' ')}:00Z (hourly mean)`
  if (resolution && resolution !== 'raw') return (t) => `${iso(t).slice(0, 19).replace('T', ' ')}Z (${resolution} mean)`
  return (t) => `${iso(t).slice(0, 19).replace('T', ' ')}Z`
}
export const fmtRange = (a, b) => {
  const A = iso(a), B = iso(b)
  return A.slice(0, 10) === B.slice(0, 10) ? `${A.slice(0, 10)} ${A.slice(11, 19)} – ${B.slice(11, 19)} UTC` : `${A.slice(0, 16).replace('T', ' ')} – ${B.slice(0, 16).replace('T', ' ')} UTC`
}
export const RES_LABEL = { raw: 'every point', hour: 'hourly means', day: 'daily means' }

// ------------------------------------------------------------------ animation policy
// Animate a line drawing in when the chart first gets data or the window changes; never on live poll updates
// (that would re-draw every few seconds). Disabled entirely for prefers-reduced-motion.
export function useEntryAnimation(key) {
  const reduced = useReducedMotion()
  const [on, setOn] = useState(true)
  useEffect(() => {
    setOn(true)
    const id = setTimeout(() => setOn(false), 1000)
    return () => clearTimeout(id)
  }, [key])
  return !reduced && on
}

// ------------------------------------------------------------------ zoom / pan (client side, on loaded points)
/**
 * Drag across the plot to zoom into that time span; buttons zoom in/out around the centre, pan within the loaded
 * data and reset. Works on numeric time x-axes (`t` in ms). Returns chart props + the visible points.
 */
export function useChartZoom(points, resetKey) {
  const [domain, setDomain] = useState(null)           // [from, to] in ms, null = full extent
  const [sel, setSel] = useState(null)                 // { a, b } while dragging
  const dragging = useRef(false)
  useEffect(() => { setDomain(null); setSel(null) }, [resetKey])
  const extent = useMemo(() => (points?.length ? [points[0].t, points[points.length - 1].t] : null), [points])
  const clamp = useCallback(([a, b]) => {
    if (!extent) return null
    const span = Math.max(b - a, 1000)
    let lo = Math.max(extent[0], a)
    let hi = lo + span
    if (hi > extent[1]) { hi = extent[1]; lo = Math.max(extent[0], hi - span) }
    return hi - lo >= (extent[1] - extent[0]) * 0.999 ? null : [lo, hi]
  }, [extent])
  const visible = useMemo(() => (domain && points ? points.filter((p) => p.t >= domain[0] && p.t <= domain[1]) : points), [points, domain])
  const cur = domain || extent
  const zoomBy = (f) => { if (!cur) return; const c = (cur[0] + cur[1]) / 2, h = ((cur[1] - cur[0]) * f) / 2; setDomain(clamp([c - h, c + h])) }
  const panBy = (f) => { if (!domain) return; const d = (domain[1] - domain[0]) * f; setDomain(clamp([domain[0] + d, domain[1] + d])) }
  const chartProps = {
    onMouseDown: (e) => { if (e?.activeLabel != null) { dragging.current = true; setSel({ a: e.activeLabel, b: e.activeLabel }) } },
    onMouseMove: (e) => { if (dragging.current && e?.activeLabel != null) setSel((s) => (s ? { ...s, b: e.activeLabel } : s)) },
    onMouseUp: () => {
      dragging.current = false
      setSel((s) => {
        if (s && Math.abs(s.b - s.a) >= 2000) setDomain(clamp([Math.min(s.a, s.b), Math.max(s.a, s.b)]))
        return null
      })
    },
    onMouseLeave: () => { dragging.current = false; setSel(null) },
  }
  return {
    domain, sel, visible, chartProps, zoomed: !!domain, extent,
    // explicit numeric extent: with 'dataMin'/'dataMax' a child series carrying its own data (the anomaly Scatter)
    // made recharts compute the axis from that series alone, collapsing the time axis onto the anomaly instant
    xDomain: domain || extent || ['dataMin', 'dataMax'],
    zoomIn: () => zoomBy(0.5), zoomOut: () => (domain ? zoomBy(2) : null), reset: () => setDomain(null),
    panLeft: () => panBy(-0.5), panRight: () => panBy(0.5),
  }
}

export function ZoomControls({ z, onOlder, onNewer, canNewer, label }) {
  const b = 'rounded-md p-1 text-muted transition-colors hover:bg-panel-2 hover:text-text disabled:opacity-30 disabled:hover:bg-transparent'
  return (
    <div className="flex items-center gap-0.5" role="toolbar" aria-label={`${label || 'Chart'} zoom and pan`}>
      {/* zoomed: pan inside the loaded data; not zoomed: page the whole window to older / newer server data */}
      <button className={b} onClick={() => (z.zoomed ? z.panLeft() : onOlder?.())} disabled={!z.zoomed && !onOlder}
        title={z.zoomed ? 'Pan left' : 'Older data'} aria-label={z.zoomed ? 'Pan left' : 'Older data'}><ChevronLeft size={14} /></button>
      <button className={b} onClick={z.zoomIn} disabled={!z.extent} title="Zoom in (or drag across the chart)" aria-label="Zoom in"><ZoomIn size={14} /></button>
      <button className={b} onClick={z.zoomOut} disabled={!z.zoomed} title="Zoom out" aria-label="Zoom out"><ZoomOut size={14} /></button>
      <button className={b} onClick={() => (z.zoomed ? z.panRight() : onNewer?.())} disabled={!z.zoomed && !(onNewer && canNewer)}
        title={z.zoomed ? 'Pan right' : 'Newer data'} aria-label={z.zoomed ? 'Pan right' : 'Newer data'}><ChevronRight size={14} /></button>
      <button className={b} onClick={z.reset} disabled={!z.zoomed} title="Reset zoom" aria-label="Reset zoom"><RotateCcw size={13} /></button>
    </div>
  )
}
