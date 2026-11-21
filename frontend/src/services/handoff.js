// Sign-in handoff between the onboarding site and an application (authorization code + PKCE S256).
// Nothing long-lived ever travels in a URL: only a 60 s single-use code, bound to this app, its exact redirect URI
// and a verifier that never leaves this browser tab's sessionStorage.
import { APP, ONBOARD_URL } from './appContext'
import { API_BASE, session } from './api'

// role landing page when no specific page was requested (regression: the handoff always landed on '/')
function landingFor(user) {
  if (APP !== 'app') return '/'
  return { platform_operator: '/fleet-analytics', incident_responder: '/incidents' }[user?.role] || '/'
}

const KEY = `nexora.handoff.${APP}`

function b64url(bytes) {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
function randomString(n = 48) {
  const a = new Uint8Array(n)
  crypto.getRandomValues(a)
  return b64url(a)
}
async function challengeFor(verifier) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))
  return b64url(new Uint8Array(digest))
}
export const redirectUri = () => `${window.location.origin}/auth/callback`

/** Send the browser to the onboarding site to sign in (or reuse its session) and come back with a code. */
export async function startLogin(next, { expired = false } = {}) {
  const verifier = randomString(48)
  const state = randomString(16)
  const target = typeof next === 'string' && next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/auth/') ? next : '/'
  try { sessionStorage.setItem(KEY, JSON.stringify({ verifier, state, next: target })) } catch { /* private mode: continue */ }
  const challenge = await challengeFor(verifier)
  const q = new URLSearchParams({ app: APP, redirect_uri: redirectUri(), state, code_challenge: challenge, code_challenge_method: 'S256' })
  if (expired) q.set('notice', 'expired')          // the onboarding sign-in page shows a one-time "session expired"
  window.location.assign(`${ONBOARD_URL}/continue?${q}`)
}

/** Complete the handoff on /auth/callback. Returns the path to continue to. Throws on any mismatch. */
export async function completeLogin() {
  const params = new URLSearchParams(window.location.search)
  const code = params.get('code')
  const state = params.get('state')
  window.history.replaceState(null, '', '/auth/callback')            // the code never lingers in the address bar
  let pending = null
  try { pending = JSON.parse(sessionStorage.getItem(KEY) || 'null'); sessionStorage.removeItem(KEY) } catch { /* ignore */ }
  if (!code || !pending || pending.state !== state) throw new Error('This sign-in link is invalid or was already used.')
  const res = await fetch(`${API_BASE}/identity/token`, {
    method: 'POST', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'nexora', 'X-Nexora-App': APP },
    body: JSON.stringify({ app: APP, code, code_verifier: pending.verifier, redirect_uri: redirectUri() }),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(res.status === 403 ? 'Your account is not authorised for this application.' : 'Sign-in could not be completed. Please try again.')
  session.clear()
  session.set(data.token, data.user)
  const next = pending.next || '/'
  return next === '/' ? landingFor(data.user) : next
}
