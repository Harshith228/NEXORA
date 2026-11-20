import { useMemo, useState } from 'react'
import { KeyRound, MailPlus, RotateCw, ShieldCheck, UserCheck, UserPlus, Users, UserX, XCircle } from 'lucide-react'
import { api, session } from '../services/api'
import { usePoll } from '../hooks/usePoll'
import DataTable from '../components/DataTable'
import { ConfirmationDialog, EmptyState, MetricCard, Modal, PageHeader, RefreshButton, Reveal, SearchInput, Tabs } from '../components/ds'
import { useToast } from '../components/Toast'
import { Card, Spinner, fmtDateTime } from '../components/ui'
import { InvitationResult, InviteForm, OneTimeLink, ROLE_LABEL, StateChip, TENANT_ROLES } from '../components/admin'

function userState(u) {
  if (!u.is_active) return 'inactive'
  if (u.locked_until && new Date(u.locked_until) > new Date()) return 'locked'
  if (u.must_change_password) return 'setup pending'
  return 'active'
}

export default function UsersAccess() {
  const me = session.user
  const { push } = useToast()
  const manage = (me?.permissions || []).includes('users:manage')
  const [tab, setTab] = useState('users')
  const [q, setQ] = useState('')
  const [inviteOpen, setInviteOpen] = useState(false)
  const [confirm, setConfirm] = useState(null)        // { kind, row }
  const [secret, setSecret] = useState(null)          // { title, url, expires } | { invitation result }
  const [busy, setBusy] = useState(false)
  const [roleEdit, setRoleEdit] = useState(null)
  const users = usePoll((signal) => (manage ? api('/admin/users', { signal, expect: 'array' }) : Promise.resolve([])), 10000)
  const invites = usePoll((signal) => (manage ? api('/admin/invitations', { signal, expect: 'array' }) : Promise.resolve([])), 10000)
  const overview = usePoll((signal) => api('/overview', { signal, expect: 'object' }), 30000)

  const filteredUsers = useMemo(() => (users.data || []).filter((u) => !q || `${u.username} ${u.display_name} ${u.email || ''} ${u.role}`.toLowerCase().includes(q.toLowerCase())), [users.data, q])
  const filteredInvites = useMemo(() => (invites.data || []).filter((i) => !q || `${i.email} ${i.role} ${i.state}`.toLowerCase().includes(q.toLowerCase())), [invites.data, q])
  if (!manage) return <div><PageHeader title="Users & Access" /><EmptyState title="Administrators only" Icon={ShieldCheck}>Ask an administrator of your organisation to manage users and invitations.</EmptyState></div>

  const all = users.data || []
  const pending = (invites.data || []).filter((i) => i.state === 'pending').length
  const refresh = () => { users.refresh(); invites.refresh() }

  async function act() {
    const { kind, row } = confirm
    setBusy(true)
    try {
      if (kind === 'deactivate') await api(`/admin/users/${row.id}/deactivate`, { method: 'POST' })
      if (kind === 'activate') await api(`/admin/users/${row.id}/activate`, { method: 'POST' })
      if (kind === 'reset') {
        const r = await api(`/admin/users/${row.id}/password-reset`, { method: 'POST', expect: 'object' })
        setSecret({ title: `Single-use password reset link for ${row.display_name || row.username}.`, url: r.reset_url, expires: r.expires_at })
      }
      if (kind === 'revoke') await api(`/admin/invitations/${row.id}/revoke`, { method: 'POST' })
      if (kind === 'resend') {
        const r = await api(`/admin/invitations/${row.id}/resend`, { method: 'POST', expect: 'object' })
        setSecret({ invitation: r })
      }
      push({ title: { deactivate: 'User deactivated — sessions revoked', activate: 'User activated', reset: 'Reset link issued', revoke: 'Invitation revoked', resend: 'New invitation link issued' }[kind], message: row.email || row.username, tone: 'success' })
      setConfirm(null); refresh()
    } catch (e) { push({ title: 'Action failed', message: e.message, tone: 'error' }) } finally { setBusy(false) }
  }

  async function saveRole() {
    setBusy(true)
    try {
      await api(`/admin/users/${roleEdit.row.id}`, { method: 'PATCH', body: { role: roleEdit.role } })
      push({ title: 'Role updated', message: `${roleEdit.row.username} → ${ROLE_LABEL[roleEdit.role]} (signed out of existing sessions)`, tone: 'success' })
      setRoleEdit(null); users.refresh()
    } catch (e) { push({ title: 'Role change failed', message: e.message, tone: 'error' }) } finally { setBusy(false) }
  }

  const CONFIRM = {
    deactivate: { title: 'Deactivate user', tone: 'danger', label: 'Deactivate', msg: (r) => `${r.display_name || r.username} will be signed out everywhere and can no longer sign in. Their audit history is kept.` },
    activate: { title: 'Activate user', label: 'Activate', msg: (r) => `${r.display_name || r.username} will be able to sign in again.` },
    reset: { title: 'Issue password reset link', label: 'Issue link', msg: (r) => `A single-use reset link for ${r.username} is generated and shown once. Their current sessions end when they set a new password.` },
    revoke: { title: 'Revoke invitation', tone: 'danger', label: 'Revoke', msg: (r) => `The invitation link for ${r.email} stops working immediately.` },
    resend: { title: 'Resend invitation', label: 'Issue new link', msg: (r) => `A new single-use link is issued for ${r.email}; the previous link stops working.` },
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Users & Access"
        description={`People who can sign in to ${overview.data?.tenant?.name || 'this organisation'}. Accounts are created only by accepting a single-use invitation; collectors are devices and never appear here.`}
        actions={<><RefreshButton onClick={refresh} loading={users.loading} /><button className="btn btn-primary" onClick={() => setInviteOpen(true)}><UserPlus size={14} />Invite user</button></>} />
      <Reveal className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <MetricCard label="Active users" value={all.filter((u) => u.is_active).length} Icon={Users} tone="ok" />
        <MetricCard label="Administrators" value={all.filter((u) => u.is_active && u.role === 'tenant_admin').length} Icon={ShieldCheck} />
        <MetricCard label="Pending invitations" value={pending} Icon={MailPlus} onClick={() => setTab('invitations')} />
        <MetricCard label="Inactive or locked" value={all.filter((u) => ['inactive', 'locked'].includes(userState(u))).length} Icon={UserX} tone={all.some((u) => userState(u) === 'locked') ? 'warn' : undefined} />
      </Reveal>
      <Card>
        <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
          <Tabs value={tab} onChange={setTab} tabs={[{ value: 'users', label: 'Users', count: all.length }, { value: 'invitations', label: 'Invitations', count: (invites.data || []).length }]} />
          <SearchInput value={q} onChange={setQ} placeholder={tab === 'users' ? 'Search name, email, role…' : 'Search email, state…'} label="Search" />
        </div>
        {tab === 'users' ? (
          <DataTable rows={filteredUsers} loading={users.loading} error={users.error} onRetry={users.refresh} rowKey={(r) => r.id} empty="No users yet — invite your first teammate."
            columns={[
              { key: 'display_name', header: 'User', render: (r) => <div><div className="font-medium">{r.display_name}{r.username === me?.username && <span className="chip ml-1.5">you</span>}</div><div className="text-[11px] text-muted">{r.username}{r.email ? ` · ${r.email}` : ''}</div></div> },
              { key: 'role', header: 'Role', render: (r) => <span className="chip">{ROLE_LABEL[r.role] || r.role}</span> },
              { key: 'state', header: 'Status', sortValue: userState, render: (r) => <StateChip state={userState(r)} /> },
              { key: 'last_login_at', header: 'Last sign-in', render: (r) => <span className="mono text-xs">{r.last_login_at ? fmtDateTime(r.last_login_at) : 'never'}</span> },
              { key: 'created_at', header: 'Created', render: (r) => <span className="mono text-xs">{fmtDateTime(r.created_at)}</span> },
              { key: 'actions', header: '', sortable: false, render: (r) => r.username === me?.username ? <span className="text-[11px] text-muted">—</span> : (
                <div className="flex justify-end gap-1">
                  <button className="btn" title="Change role" aria-label={`Change role of ${r.username}`} onClick={() => setRoleEdit({ row: r, role: r.role })}><ShieldCheck size={13} /></button>
                  <button className="btn" title="Issue password reset link" aria-label={`Reset password of ${r.username}`} onClick={() => setConfirm({ kind: 'reset', row: r })} disabled={!r.is_active}><KeyRound size={13} /></button>
                  {r.is_active
                    ? <button className="btn" title="Deactivate" aria-label={`Deactivate ${r.username}`} onClick={() => setConfirm({ kind: 'deactivate', row: r })}><UserX size={13} /></button>
                    : <button className="btn" title="Activate" aria-label={`Activate ${r.username}`} onClick={() => setConfirm({ kind: 'activate', row: r })}><UserCheck size={13} /></button>}
                </div>) },
            ]} />
        ) : (
          <DataTable rows={filteredInvites} loading={invites.loading} error={invites.error} onRetry={invites.refresh} rowKey={(r) => r.id} empty="No invitations sent yet."
            columns={[
              { key: 'email', header: 'Invitee', render: (r) => <div><div className="font-medium">{r.email}</div>{r.display_name && <div className="text-[11px] text-muted">{r.display_name}</div>}</div> },
              { key: 'role', header: 'Role', render: (r) => <span className="chip">{ROLE_LABEL[r.role] || r.role}</span> },
              { key: 'state', header: 'Status', render: (r) => <StateChip state={r.state} /> },
              { key: 'delivery', header: 'Delivery', render: (r) => <span className="text-xs text-muted">{{ manual: 'link shared manually', email_sent: 'emailed', email_failed: 'email failed' }[r.delivery] || r.delivery}{r.sent_count > 1 ? ` · sent ${r.sent_count}×` : ''}</span> },
              { key: 'created_by', header: 'Invited by', render: (r) => <span className="text-xs">{r.created_by}</span> },
              { key: 'expires_at', header: 'Expires', render: (r) => <span className="mono text-xs">{r.state === 'accepted' ? `accepted ${fmtDateTime(r.accepted_at)}` : fmtDateTime(r.expires_at)}</span> },
              { key: 'actions', header: '', sortable: false, render: (r) => ['pending', 'expired'].includes(r.state) ? (
                <div className="flex justify-end gap-1">
                  <button className="btn" title="Resend (new link)" aria-label={`Resend invitation to ${r.email}`} onClick={() => setConfirm({ kind: 'resend', row: r })}><RotateCw size={13} /></button>
                  <button className="btn" title="Revoke" aria-label={`Revoke invitation to ${r.email}`} onClick={() => setConfirm({ kind: 'revoke', row: r })}><XCircle size={13} /></button>
                </div>) : null },
            ]} />
        )}
      </Card>

      <Modal open={inviteOpen} onClose={() => { setInviteOpen(false); refresh() }} title="Invite a user" width={540}
        footer={<button className="btn" onClick={() => { setInviteOpen(false); refresh() }}>Close</button>}>
        {inviteOpen && <InviteForm roles={TENANT_ROLES} onCreated={() => refresh()} />}
      </Modal>
      <Modal open={!!secret} onClose={() => setSecret(null)} title={secret?.invitation ? 'New invitation link' : 'Password reset link'} width={540}
        footer={<button className="btn btn-primary" onClick={() => setSecret(null)}>Done</button>}>
        {secret?.invitation ? <InvitationResult result={secret.invitation} /> : secret && <OneTimeLink title={secret.title} url={secret.url} expires={secret.expires} />}
      </Modal>
      <Modal open={!!roleEdit} onClose={() => setRoleEdit(null)} title={`Change role — ${roleEdit?.row.username || ''}`}
        footer={<><button className="btn" onClick={() => setRoleEdit(null)}>Cancel</button><button className="btn btn-primary" disabled={busy || roleEdit?.role === roleEdit?.row.role} onClick={saveRole}>{busy && <Spinner />}Save role</button></>}>
        {roleEdit && (
          <div className="space-y-2">
            {TENANT_ROLES.map((r) => (
              <label key={r} className={`flex cursor-pointer items-start gap-2 rounded-lg border p-2.5 text-sm ${roleEdit.role === r ? 'border-accent bg-accent/5' : 'border-line'}`}>
                <input type="radio" name="role" checked={roleEdit.role === r} onChange={() => setRoleEdit({ ...roleEdit, role: r })} className="mt-1" />
                <span><b>{ROLE_LABEL[r]}</b><span className="block text-xs text-muted">{{ tenant_admin: 'Everything, including users, devices, alert rules and settings.', incident_responder: 'Investigate and act on incidents and alerts; run approved remediation.', tenant_viewer: 'Read-only dashboards.' }[r]}</span></span>
              </label>))}
            <p className="text-xs text-muted">The user is signed out of existing sessions so the new role applies immediately. The last active administrator cannot be demoted.</p>
          </div>)}
      </Modal>
      <ConfirmationDialog open={!!confirm} title={confirm ? CONFIRM[confirm.kind].title : ''} tone={confirm ? CONFIRM[confirm.kind].tone : undefined} busy={busy}
        confirmLabel={confirm ? CONFIRM[confirm.kind].label : ''} message={confirm ? CONFIRM[confirm.kind].msg(confirm.row) : ''} onCancel={() => setConfirm(null)} onConfirm={act} />
    </div>
  )
}
