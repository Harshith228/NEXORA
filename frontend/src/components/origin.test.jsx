import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import { OriginBadge, fmtVal } from './ui'

describe('OriginBadge - REAL / SYNTHETIC / HYBRID labels are shown as reported, never guessed', () => {
  it.each([['real', 'REAL'], ['synthetic', 'SYNTHETIC'], ['hybrid', 'HYBRID'], [null, 'UNLABELLED'], [undefined, 'UNLABELLED'],
    ['production', 'UNLABELLED']])('origin %s -> %s', (origin, label) => {
    const { container } = render(<OriginBadge origin={origin} />)
    expect(container.querySelector('[data-testid="origin-badge"]').textContent).toBe(label)
  })
})

describe('fmtVal for contract 1.2 units', () => {
  it('formats MB/s, hours and small Mbps; missing stays a dash (never 0)', () => {
    expect(fmtVal(3.256, 'MB/s')).toBe('3.26 MB/s')
    expect(fmtVal(26.5, 'h')).toBe('26.5 h')
    expect(fmtVal(72, 'h')).toBe('3.0 d')
    expect(fmtVal(0.188, 'Mbps')).toBe('0.19 Mbps')
    expect(fmtVal(null, 'MB/s')).toBe('—')
  })
})
