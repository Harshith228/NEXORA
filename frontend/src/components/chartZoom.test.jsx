import { describe, expect, it } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { fmtRange, tickFormatter, tooltipTime, useChartZoom } from './chartZoom'

const T0 = Date.UTC(2026, 10, 20, 12, 0, 0)
const points = Array.from({ length: 101 }, (_, i) => ({ t: T0 + i * 60000, a: i }))      // 100 minutes

describe('useChartZoom', () => {
  it('zooms in around the centre, out again, and resets', () => {
    const { result } = renderHook(() => useChartZoom(points, 'k'))
    expect(result.current.zoomed).toBe(false)
    act(() => result.current.zoomIn())
    const [a, b] = result.current.domain
    expect(b - a).toBe(50 * 60000)
    expect((a + b) / 2).toBe(T0 + 50 * 60000)
    expect(result.current.visible.every((p) => p.t >= a && p.t <= b)).toBe(true)
    act(() => result.current.zoomOut())
    expect(result.current.zoomed).toBe(false)                           // back to the full extent
    act(() => result.current.zoomIn())
    act(() => result.current.reset())
    expect(result.current.domain).toBeNull()
  })
  it('drag-selects a range and pans within the data', () => {
    const { result } = renderHook(() => useChartZoom(points, 'k'))
    act(() => result.current.chartProps.onMouseDown({ activeLabel: T0 + 10 * 60000 }))
    act(() => result.current.chartProps.onMouseMove({ activeLabel: T0 + 30 * 60000 }))
    act(() => result.current.chartProps.onMouseUp())
    expect(result.current.domain).toEqual([T0 + 10 * 60000, T0 + 30 * 60000])
    act(() => result.current.panLeft())
    expect(result.current.domain).toEqual([T0, T0 + 20 * 60000])        // clamped at the first point
    act(() => result.current.panRight())
    expect(result.current.domain).toEqual([T0 + 10 * 60000, T0 + 30 * 60000])
  })
  it('ignores tiny drags (clicks) and resets when the data window changes', () => {
    const { result, rerender } = renderHook(({ k }) => useChartZoom(points, k), { initialProps: { k: 'a' } })
    act(() => result.current.chartProps.onMouseDown({ activeLabel: T0 }))
    act(() => result.current.chartProps.onMouseUp())
    expect(result.current.domain).toBeNull()
    act(() => result.current.zoomIn())
    rerender({ k: 'b' })
    expect(result.current.domain).toBeNull()
  })
})

describe('time formatting is UTC and matches the resolution', () => {
  it('formats ticks by span', () => {
    expect(tickFormatter(3600e3)(T0)).toBe('12:00')
    expect(tickFormatter(3 * 86400e3)(T0)).toBe('11-20 12h')
    expect(tickFormatter(30 * 86400e3)(T0)).toBe('11-20')
  })
  it('labels tooltips precisely', () => {
    expect(tooltipTime('raw')(T0 + 7000)).toBe('2026-11-20 12:00:07Z')
    expect(tooltipTime('60s')(T0)).toBe('2026-11-20 12:00:00Z (60s mean)')
    expect(tooltipTime('hour')(T0)).toBe('2026-11-20 12:00Z (hourly mean)')
    expect(tooltipTime('day')(T0)).toBe('2026-11-20 (daily mean)')
    expect(fmtRange(T0, T0 + 1800e3)).toBe('2026-11-20 12:00:00 – 12:30:00 UTC')
  })
})
