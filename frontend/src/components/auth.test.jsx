import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import { FormAlert, hasContent, homeFor, passwordChecks, safeNext } from './auth'
import { loginError } from '../pages/Login'
import { codeFrom } from '../pages/Register'

describe('FormAlert (regression: empty red notification on the sign-in page)', () => {
  it('renders nothing for null / false / empty children, including arrays of them', () => {
    for (const children of [null, false, undefined, '', '   ', [null, false], [false, null, '']]) {
      const { container } = render(<FormAlert>{children}</FormAlert>)
      expect(container.innerHTML).toBe('')
    }
    expect(hasContent([null, false])).toBe(false)
  })
  it('renders real messages with the right role', () => {
    const { getByRole } = render(<FormAlert>Incorrect email address or password.</FormAlert>)
    expect(getByRole('alert').textContent).toContain('Incorrect email address or password.')
    const info = render(<FormAlert tone="info">Your session expired.</FormAlert>)
    expect(info.getByRole('status').textContent).toContain('session expired')
  })
})

describe('login error messages', () => {
  it('never distinguishes unknown accounts from wrong passwords', () => {
    expect(loginError({ status: 401, message: 'invalid username or password' })).toBe('Incorrect email address or password.')
  })
  it('explains account states only when the server reports them (correct password)', () => {
    expect(loginError({ status: 403, message: 'account deactivated' })).toMatch(/deactivated/)
    expect(loginError({ status: 403, message: 'organisation suspended' })).toMatch(/suspended/)
    expect(loginError({ status: 403, message: 'email address not verified' })).toMatch(/Verify your e-mail/)
    expect(loginError({ status: 429 })).toMatch(/paused/)
    expect(loginError({ status: 0 })).toMatch(/unreachable/)
    expect(loginError(null)).toBeNull()
  })
})

describe('auth helpers', () => {
  it('sends each role to its home page', () => {
    expect(homeFor({ role: 'platform_operator' })).toBe('/fleet-analytics')
    expect(homeFor({ role: 'incident_responder' })).toBe('/incidents')
    expect(homeFor({ role: 'tenant_viewer' })).toBe('/')
    expect(homeFor({ role: 'tenant_admin' })).toBe('/')
    expect(homeFor({ role: 'applicant' })).toBe('/request-access')
  })
  it('only allows same-app, non-auth redirect targets', () => {
    expect(safeNext('/incidents')).toBe('/incidents')
    for (const bad of ['//evil.example', 'https://evil.example', '/login', '/register', '/', null]) expect(safeNext(bad)).toBeNull()
  })
  it('mirrors the server password policy', () => {
    expect(passwordChecks('short', 'bob', 'short').every((c) => c.ok)).toBe(false)
    expect(passwordChecks('Correct-Horse-42', 'alice', 'Correct-Horse-42').every((c) => c.ok)).toBe(true)
    expect(passwordChecks('alice-Horse-4242', 'alice').find((c) => /username/.test(c.label)).ok).toBe(false)
  })
  it('extracts organisation access tokens from both link formats', () => {
    expect(codeFrom('https://nexora.example/request-access/org_abc-DEF_123')).toBe('org_abc-DEF_123')
    expect(codeFrom('https://nexora.example/register#org=org_abc123')).toBe('org_abc123')
    expect(codeFrom('  org_plain_code_1  ')).toBe('org_plain_code_1')
  })
})
