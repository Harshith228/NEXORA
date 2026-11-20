import { Children, useId, useState } from 'react'
import { motion } from 'framer-motion'
import { AlertCircle, Check, Eye, EyeOff, Fingerprint, Lock, Radar, ServerCog, ShieldCheck, X } from 'lucide-react'
import { ThemeToggle } from './ui'
import { APP } from '../services/appContext'

// Role-based landing page after sign-in. The backend still enforces every permission; this only picks a sensible
// first screen for each role.
export function homeFor(user) {
  if (APP === 'onboard') return user?.role === 'applicant' ? '/request-access' : '/continue'
  switch (user?.role) {
    case 'platform_operator': return '/fleet-analytics'     // central platform dashboard (all customers)
    case 'incident_responder': return '/incidents'
    case 'applicant': return '/request-access'           // account without an organisation yet
    default: return '/'
  }
}

// Only same-app, non-auth paths may be used as a post-login redirect target (no open redirects).
export function safeNext(path) {
  if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//')) return null
  if (['/login', '/forgot-password', '/reset-password', '/accept-invite', '/register', '/verify-email'].some((p) => path.startsWith(p))) return null
  return path === '/' ? null : path
}

// Read a one-time token from the URL fragment (#token=…) and immediately strip it from the address bar/history.
// Idempotent (React StrictMode calls state initialisers twice): the token is cached per path once stripped.
let fragmentCache = { path: null, token: null }
export function takeFragmentToken() {
  const path = window.location.pathname
  const m = /(?:^#|&)token=([^&]+)/.exec(window.location.hash || '')
  if (m) {
    fragmentCache = { path, token: decodeURIComponent(m[1]) }
    window.history.replaceState(null, '', path)
  }
  return fragmentCache.path === path ? fragmentCache.token : null
}

const POINTS = [
  { Icon: ShieldCheck, title: 'Privacy-first by design', text: 'Raw telemetry stays on your collectors. Only redacted, contract-validated metrics reach the platform.' },
  { Icon: Fingerprint, title: 'Strict tenant isolation', text: 'Every request is scoped server-side to your organisation — never by the browser.' },
  { Icon: ServerCog, title: 'Devices are not users', text: 'Collectors enroll with expiring tokens and their own credentials, separate from human sign-in.' },
]

export function AuthLayout({ title, subtitle, children, footer }) {
  return (
    <div className="grid min-h-full lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
      <aside className="relative hidden overflow-hidden border-r border-line bg-sidebar p-10 lg:flex lg:flex-col">
        <div className="pointer-events-none absolute -left-24 -top-24 h-80 w-80 rounded-full bg-accent/10 blur-3xl" aria-hidden />
        <div className="pointer-events-none absolute -bottom-32 right-0 h-96 w-96 rounded-full bg-accent/5 blur-3xl" aria-hidden />
        <div className="relative flex items-center gap-3">
          <Radar className="text-accent" size={30} aria-hidden />
          <div><div className="text-xl font-bold tracking-wider">NEXORA</div>
            <div className="text-xs text-muted">Secure AIOps Observability</div></div>
        </div>
        <div className="relative my-auto max-w-md">
          <h2 className="text-3xl font-semibold leading-tight">Operational intelligence without handing over your raw data.</h2>
          <ul className="mt-8 space-y-5">
            {POINTS.map(({ Icon, title: t, text }, i) => (
              <motion.li key={t} className="flex gap-3" initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: 0.1 + i * 0.08 }}>
                <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-accent/15 text-accent"><Icon size={16} aria-hidden /></span>
                <span><span className="block text-sm font-medium">{t}</span><span className="block text-sm text-muted">{text}</span></span>
              </motion.li>))}
          </ul>
        </div>
        <p className="relative text-xs text-muted">Sessions use a short-lived in-memory access token and an HttpOnly refresh cookie.</p>
      </aside>
      <main className="flex items-center justify-center p-4 sm:p-8">
        <motion.div className="w-full max-w-[420px]" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.25 }}>
          <div className="mb-8 flex items-center gap-3">
            <Radar className="text-accent lg:hidden" size={26} aria-hidden />
            <span className="text-lg font-bold tracking-wider lg:hidden">NEXORA</span>
            <ThemeToggle className="ml-auto" />
          </div>
          <h1 className="text-2xl font-semibold">{title}</h1>
          {subtitle && <p className="mt-1.5 text-sm text-muted">{subtitle}</p>}
          <div className="mt-6">{children}</div>
          {footer && <div className="mt-8 border-t border-line pt-5 text-sm text-muted">{footer}</div>}
        </motion.div>
      </main>
    </div>
  )
}

export function Field({ label, hint, children, id }) {
  return (
    <div>
      <label htmlFor={id} className="mb-1.5 block text-sm font-medium">{label}</label>
      {children}
      {hint && <p className="mt-1 text-xs text-muted">{hint}</p>}
    </div>
  )
}

export const inputCls = 'w-full rounded-lg border border-line bg-bg px-3 py-2.5 text-sm outline-none transition-colors focus:border-accent disabled:opacity-60'

export function PasswordInput({ id, value, onChange, autoComplete = 'current-password', placeholder, autoFocus, invalid }) {
  const [show, setShow] = useState(false)
  return (
    <div className="relative">
      <input id={id} type={show ? 'text' : 'password'} value={value} onChange={(e) => onChange(e.target.value)} autoComplete={autoComplete}
        placeholder={placeholder} autoFocus={autoFocus} aria-invalid={invalid || undefined} spellCheck={false}
        className={`${inputCls} pr-11 ${invalid ? 'border-crit' : ''}`} />
      <button type="button" onClick={() => setShow((s) => !s)} aria-label={show ? 'Hide password' : 'Show password'} aria-pressed={show}
        className="absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-lg text-muted hover:text-text">
        {show ? <EyeOff size={16} /> : <Eye size={16} />}
      </button>
    </div>
  )
}

// Mirrors the server policy (saas_backend/security/sessions.py::password_problems); the server remains authoritative.
export function passwordChecks(pw, username, confirm) {
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length
  const checks = [
    { ok: pw.length >= 12 && pw.length <= 128, label: '12–128 characters' },
    { ok: classes >= 3, label: '3 of: lowercase, uppercase, digit, symbol' },
    { ok: !username || !pw.toLowerCase().includes(username.toLowerCase()), label: 'Does not contain your username' },
  ]
  if (confirm !== undefined) checks.push({ ok: pw.length > 0 && pw === confirm, label: 'Passwords match' })
  return checks
}

export function PasswordChecklist({ checks }) {
  return (
    <ul className="mt-2 grid gap-1 text-xs" aria-label="Password requirements">
      {checks.map((c) => (
        <li key={c.label} className={`flex items-center gap-1.5 ${c.ok ? 'text-good' : 'text-muted'}`}>
          {c.ok ? <Check size={12} aria-hidden /> : <X size={12} aria-hidden />}{c.label}
          <span className="sr-only">{c.ok ? '(met)' : '(not met)'}</span>
        </li>))}
    </ul>
  )
}

// Renders nothing unless it has real content: `null`, `false`, '' and arrays of them (e.g. `{msg}{cond && x}`)
// must never produce an empty alert box (root cause of the "empty red notification" on the sign-in page).
export function hasContent(children) {
  return Children.toArray(children).some((c) => (typeof c === 'string' ? c.trim() !== '' : true))
}

export function FormAlert({ tone = 'error', children }) {
  const id = useId()
  if (!hasContent(children)) return null
  const cls = tone === 'error' ? 'border-crit/40 bg-crit/10 text-crit' : tone === 'success' ? 'border-good/40 bg-good/10 text-good' : 'border-line bg-panel-2 text-text'
  return (
    <motion.div id={id} role={tone === 'error' ? 'alert' : 'status'} initial={{ opacity: 0, y: -4 }} animate={{ opacity: 1, y: 0 }}
      className={`flex items-start gap-2 rounded-lg border px-3 py-2.5 text-sm ${cls}`}>
      {tone === 'error' ? <AlertCircle size={16} className="mt-0.5 shrink-0" aria-hidden /> : <Lock size={16} className="mt-0.5 shrink-0" aria-hidden />}
      <div>{children}</div>
    </motion.div>
  )
}
