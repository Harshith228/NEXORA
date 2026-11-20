import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { KeyRound, LogOut, Monitor, ShieldCheck, Smartphone } from 'lucide-react'
import { api, session } from '../services/api'
import { usePoll } from '../hooks/usePoll'
import DataTable from '../components/DataTable'
import { ConfirmationDialog, KV, PageHeader, RefreshButton } from '../components/ds'
import { useToast } from '../components/Toast'
import { Card, Spinner, fmtDateTime } from '../components/ui'
import { FormAlert, PasswordChecklist, PasswordInput, passwordChecks } from '../components/auth'
import { ROLE_LABEL } from '../components/admin'

const ACTION = {
  login: 'Signed in', login_failed: 'Failed sign-in', login_denied: 'Sign-in refused (account or organisation inactive)',
  login_throttled: 'Sign-in throttled', account_locked: 'Account locked after failed attempts', logout: 'Signed out',
  logout_all: 'Signed out everywhere', password_changed: 'Password changed', password_change_failed: 'Password change failed (wrong current password)',
  password_reset_completed: 'Password reset completed', password_reset_requested: 'Password reset requested',
  password_reset_email_sent: 'Password reset email sent', session_revoked: 'Session revoked',
  refresh_token_reuse_detected: 'Suspicious session reuse — session terminated', invitation_accepted: 'Invitation accepted',
  operator_bootstrapped: 'Account provisioned',
}
const BAD = new Set(['login_failed', 'login_denied', 'login_throttled', 'account_locked', 'password_change_failed', 'refresh_token_reuse_detected'])

function device(ua) {
  if (!ua) return 'Unknown device'
  const b = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : ua.split(/[ /]/)[0]
  const os = /Windows/.test(ua) ? 'Windows' : /Mac OS X/.test(ua) ? 'macOS' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Linux/.test(ua) ? 'Linux' : ''
  return os ? `${b} on ${os}` : b
}

export default function Account() {
  const nav = useNavigate()
  const { push } = useToast()
  const me = usePoll((signal) => api('/auth/me', { signal, expect: 'object' }), 60000)
  const sessions = usePoll((signal) => api('/auth/sessions', { signal, expect: 'array' }), 15000)
  const activity = usePoll((signal) => api('/auth/activity?limit=30', { signal, expect: 'array' }), 30000)
  const [cur, setCur] = useState('')
  const [pw, setPw] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const [everywhere, setEverywhere] = useState(false)
  const u = me.data || session.user
  const checks = passwordChecks(pw, u?.username || '', confirm)

  async function changePassword(e) {
    e.preventDefault()
    if (!cur) { setErr('Enter your current password.'); return }
    if (!checks.every((c) => c.ok)) { setErr('The new password does not meet the requirements yet.'); return }
    setBusy(true); setErr(null)
    try {
      await api('/auth/password', { method: 'POST', body: { current_password: cur, new_password: pw } })
      session.clear()
      nav('/login', { replace: true, state: { notice: 'Password changed. All sessions were signed out — sign in with your new password.' } })
    } catch (e2) {
      setErr(e2.status === 400 ? 'Your current password is incorrect.' : e2.status === 422 ? e2.message.replace(/^password policy: /, 'Password policy: ') : 'The password could not be changed. Try again.')
    } finally { setBusy(false) }
  }
  async function revoke(s) {
    try {
      await api(`/auth/sessions/${s.id}/revoke`, { method: 'POST' })
      if (s.current) { session.clear(); nav('/login', { replace: true }); return }
      push({ title: 'Session revoked', message: device(s.user_agent), tone: 'success' }); sessions.refresh()
    } catch (e2) { push({ title: 'Could not revoke session', message: e2.message, tone: 'error' }) }
  }
  async function logoutAll() {
    setBusy(true)
    try { await api('/auth/logout-all', { method: 'POST' }) } finally {
      session.clear(); nav('/login', { replace: true, state: { notice: 'You were signed out on every device.' } })
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Account & Security" description="Your profile, password and active sign-ins. Changing your password signs you out everywhere."
        actions={<RefreshButton onClick={() => { sessions.refresh(); activity.refresh() }} loading={sessions.loading} />} />
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Profile" subtitle="Managed by your organisation's administrator">
          <KV items={[['Name', u?.display_name], ['Email', u?.email || '—'], ['Username', u?.username], ['Role', ROLE_LABEL[u?.role] || u?.role],
            ['Organisation', u?.role === 'platform_operator' ? 'All customer organisations (platform operator)' : (u?.tenant_name || u?.tenant_id)],
            ['Last sign-in', fmtDateTime(u?.last_login_at)], ['Password last changed', fmtDateTime(u?.password_changed_at)]]} />
        </Card>
        <Card title="Change password" subtitle="Requires your current password">
          <form onSubmit={changePassword} className="space-y-3" noValidate>
            <FormAlert>{err}</FormAlert>
            <label className="block text-xs" htmlFor="cur-pw">Current password</label>
            <PasswordInput id="cur-pw" value={cur} onChange={setCur} />
            <label className="block text-xs" htmlFor="new-pw">New password</label>
            <PasswordInput id="new-pw" value={pw} onChange={setPw} autoComplete="new-password" />
            <label className="block text-xs" htmlFor="confirm-pw">Confirm new password</label>
            <PasswordInput id="confirm-pw" value={confirm} onChange={setConfirm} autoComplete="new-password" />
            <PasswordChecklist checks={checks} />
            <button className="btn btn-primary" disabled={busy}>{busy ? <Spinner /> : <KeyRound size={14} />}Change password</button>
          </form>
        </Card>
      </div>
      <Card title="Active sessions" subtitle="Each sign-in uses a rotating refresh token in an HttpOnly cookie. Revoking one ends it immediately."
        actions={<button className="btn text-crit" onClick={() => setEverywhere(true)}><LogOut size={14} />Sign out everywhere</button>}>
        <DataTable rows={sessions.data} loading={sessions.loading} error={sessions.error} onRetry={sessions.refresh} rowKey={(r) => r.id} empty="No active sessions"
          columns={[
            { key: 'device', header: 'Device', sortValue: (r) => device(r.user_agent), render: (r) => (
              <div className="flex items-center gap-2">{/Android|iPhone|iPad/.test(r.user_agent || '') ? <Smartphone size={15} className="text-muted" /> : <Monitor size={15} className="text-muted" />}
                <span>{device(r.user_agent)}</span>{r.current && <span className="chip bg-accent/15 text-accent">this device</span>}</div>) },
            { key: 'client_ip', header: 'Address', render: (r) => <span className="mono text-xs">{r.client_ip || '—'}</span> },
            { key: 'persistent', header: 'Type', render: (r) => <span className="text-xs">{r.persistent ? 'Remembered' : 'Browser session'}</span> },
            { key: 'started_at', header: 'Signed in', render: (r) => <span className="mono text-xs">{fmtDateTime(r.started_at)}</span> },
            { key: 'last_active_at', header: 'Last refreshed', render: (r) => <span className="mono text-xs">{fmtDateTime(r.last_active_at)}</span> },
            { key: 'expires_at', header: 'Expires', render: (r) => <span className="mono text-xs">{fmtDateTime(r.expires_at)}</span> },
            { key: 'actions', header: '', sortable: false, render: (r) => <button className="btn" onClick={() => revoke(r)} aria-label="Revoke session">Revoke</button> },
          ]} />
      </Card>
      <Card title="Recent sign-in activity" subtitle="Authentication events for your account (from the audit log)">
        <DataTable rows={activity.data} loading={activity.loading} error={activity.error} onRetry={activity.refresh} rowKey={(r) => r.id} empty="No activity yet" maxHeight={360}
          columns={[
            { key: 'at', header: 'Time (UTC)', render: (r) => <span className="mono text-xs">{fmtDateTime(r.at)}</span> },
            { key: 'action', header: 'Event', render: (r) => <span className={`flex items-center gap-1.5 text-sm ${BAD.has(r.action) ? 'text-warn' : ''}`}>{!BAD.has(r.action) && <ShieldCheck size={13} className="text-good" aria-hidden />}{ACTION[r.action] || r.action}{r.remember ? <span className="chip">remember me</span> : null}</span> },
            { key: 'ip', header: 'Address', render: (r) => <span className="mono text-xs">{r.ip || '—'}</span> },
          ]} />
      </Card>
      <ConfirmationDialog open={everywhere} title="Sign out everywhere" tone="danger" busy={busy} confirmLabel="Sign out everywhere" onCancel={() => setEverywhere(false)} onConfirm={logoutAll}
        message="Every session of your account — including this one — ends immediately. You will need to sign in again." />
    </div>
  )
}
