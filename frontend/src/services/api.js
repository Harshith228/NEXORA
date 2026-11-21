// Central SaaS API client (Tier 2 only). Tenant scope is decided server-side from the JWT.
// The base URL is configurable (VITE_API_BASE); by default the Vite dev proxy forwards /api over verified TLS.
// NOTE: this SaaS app has NO client for the collectors' local consoles — raw telemetry is never fetched here.
import { APP } from './appContext'

export const API_BASE = (import.meta.env.VITE_API_BASE || '/api/v1').replace(/\/$/, '')
export const LOCAL_CONSOLE_URL = (import.meta.env.VITE_LOCAL_CONSOLE_URL || 'http://localhost:5174').replace(/\/$/, '')

// Session model: the short-lived ACCESS token is kept in memory only (never localStorage); the REFRESH token is an
// HttpOnly + Secure + SameSite=Strict cookie scoped to /api/v1/auth that JavaScript cannot read. A page reload
// restores the session by calling /auth/refresh. Only non-secret profile data is kept in localStorage.
const LEGACY_TOKEN_KEY = 'nexora.token'
// each application keeps its own cached profile (sessions are independent per app)
const USER_KEY = APP === 'app' ? 'nexora.user' : `nexora.user.${APP}`
const TENANT_KEY = APP === 'app' ? 'nexora.tenant' : `nexora.tenant.${APP}` // only used by the platform operator
// X-Nexora-App selects this application's refresh cookie / token audience on the server
const CSRF = { 'X-Requested-With': 'nexora', 'X-Nexora-App': APP }

function safeGet(k) { try { return localStorage.getItem(k) } catch { return null } }
function safeSet(k, v) { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v) } catch { /* ignore */ } }
safeSet(LEGACY_TOKEN_KEY, null) // remove tokens persisted by older builds

let accessToken = null

export const session = {
  get token() { return accessToken },
  get user() { try { return JSON.parse(safeGet(USER_KEY) || 'null') } catch { return null } },
  get tenant() { return safeGet(TENANT_KEY) },
  set(token, user) { accessToken = token; if (user) safeSet(USER_KEY, JSON.stringify(user)) },
  setTenant(t) { safeSet(TENANT_KEY, t) },
  clear() { accessToken = null; safeSet(USER_KEY, null); safeSet(TENANT_KEY, null) },
}

let refreshing = null
// Exchange the HttpOnly refresh cookie for a new access token (single flight). Resolves true/false.
export function refreshSession() {
  if (!refreshing) {
    refreshing = fetch(`${API_BASE}/auth/refresh`, { method: 'POST', credentials: 'same-origin', headers: CSRF })
      .then(async (res) => {
        if (!res.ok) return false
        const data = await res.json()
        session.set(data.token, data.user)
        return true
      })
      .catch(() => false)
      .finally(() => { setTimeout(() => { refreshing = null }, 0) })
  }
  return refreshing
}

// One-shot notice for the sign-in page ("your session expired"). Read-and-delete, so a refresh never restores it.
const NOTICE_KEY = 'nexora.notice'
export function markSessionExpired() { try { sessionStorage.setItem(NOTICE_KEY, 'session_expired') } catch { /* ignore */ } }
export function takeNotice() {
  try { const v = sessionStorage.getItem(NOTICE_KEY); sessionStorage.removeItem(NOTICE_KEY); return v } catch { return null }
}

// Session gone: the onboarding site signs people in; applications restart the handoff from there.
async function onSessionLost() {
  if (APP === 'onboard') { window.location.href = '/login'; return }
  const { startLogin } = await import('./handoff')
  await startLogin(window.location.pathname)
}

export async function logout() {
  try {
    if (accessToken) {
      await fetch(`${API_BASE}/auth/logout`, { method: 'POST', credentials: 'same-origin',
        headers: { ...CSRF, Authorization: `Bearer ${accessToken}` } })
    }
  } finally {
    session.clear()
  }
}

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status }
}

// Minimal response validation: `expect` is 'array' | 'object' | (data) => boolean
function validate(data, expect, path) {
  if (!expect) return data
  const ok = expect === 'array' ? Array.isArray(data)
    : expect === 'object' ? data !== null && typeof data === 'object' && !Array.isArray(data)
      : expect(data)
  if (!ok) throw new ApiError(0, `Unexpected response shape from ${path}`)
  return data
}

export async function api(path, { method = 'GET', body, tenantOverride, signal, expect, _retried = false } = {}) {
  const headers = { 'Content-Type': 'application/json', ...CSRF }
  if (session.token) headers.Authorization = `Bearer ${session.token}`
  const user = session.user
  const tenant = tenantOverride ?? (user?.role === 'platform_operator' ? session.tenant : null)
  if (tenant) headers['X-Tenant-Id'] = tenant
  let res
  try {
    res = await fetch(`${API_BASE}${path}`, { method, headers, body: body ? JSON.stringify(body) : undefined, signal,
      credentials: 'same-origin' })
  } catch (e) {
    if (e.name === 'AbortError') throw e
    throw new ApiError(0, 'NEXORA API unreachable — is the SaaS backend running?')
  }
  if (res.status === 401 && !path.startsWith('/auth/')) {
    // access token expired or revoked: try one silent refresh via the HttpOnly cookie, then retry once
    if (!_retried && await refreshSession()) {
      return api(path, { method, body, tenantOverride, signal, expect, _retried: true })
    }
    session.clear()
    markSessionExpired()
    await onSessionLost()
  }
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new ApiError(res.status, typeof data.detail === 'string' ? data.detail : res.statusText)
  return validate(data, expect, path)
}

// Optional links from the SaaS UI to Tier-1 Local Consoles (dev convenience; the SaaS never fetches from them).
// Configure with VITE_LOCAL_COLLECTORS='{"tenant-x":["col-x-01"]}'. The synthetic demo mapping applies only in dev.
function localCollectors() {
  try { if (import.meta.env.VITE_LOCAL_COLLECTORS) return JSON.parse(import.meta.env.VITE_LOCAL_COLLECTORS) } catch { /* ignore */ }
  return import.meta.env.DEV ? { 'tenant-alpha': ['col-alpha-01'], 'tenant-beta': ['col-beta-01'], 'tenant-customer-gamma': ['col-gamma-01'] } : {}
}
export const LOCAL_COLLECTORS = localCollectors()
