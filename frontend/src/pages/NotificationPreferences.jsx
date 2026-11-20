import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Plus, Save, Send, Trash2 } from 'lucide-react'
import { api, session } from '../services/api'
import { usePoll } from '../hooks/usePoll'
import DataTable from '../components/DataTable'
import { ConfirmationDialog, EmptyState, LoadingSkeleton, Modal, PageHeader, Segmented } from '../components/ds'
import { useToast } from '../components/Toast'
import { Card, ErrorBox, Spinner } from '../components/ui'

const CATS = [['metric', 'Metric thresholds'], ['collector', 'Collector health'], ['security', 'Security'], ['incident', 'Incidents']]

export default function NotificationPreferences() {
  const { push } = useToast()
  const manage = (session.user?.permissions || []).includes('notifications:manage')
  const isOperator = session.user?.role === 'platform_operator'
  const [scope, setScope] = useState('tenant')
  const channels = usePoll((signal) => (manage ? api(`/notifications/channels?scope=${scope}`, { signal, expect: 'array' }) : Promise.resolve([])), 0, [scope])
  const prefs = usePoll((signal) => api(`/notifications/preferences?scope=${scope}`, { signal, expect: 'object' }), 0, [scope])
  const [form, setForm] = useState(null)
  const [chForm, setChForm] = useState(null)
  const [del, setDel] = useState(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  useEffect(() => { if (prefs.data) setForm(JSON.parse(JSON.stringify(prefs.data))) }, [prefs.data])

  if (!manage) {
    return <div><PageHeader title="Notification Preferences" />
      <EmptyState title="Administrators only">Ask a tenant administrator to change notification settings. Your alerts are always visible in the bell and on the <Link className="underline" to="/alerts">Alerts</Link> page.</EmptyState></div>
  }

  async function savePrefs() {
    setBusy(true); setErr(null)
    const body = { min_severity: form.min_severity, categories: form.categories, channel_ids: form.channel_ids,
      quiet_hours: form.quiet_hours?.start && form.quiet_hours?.end ? form.quiet_hours : null,
      maintenance_windows: (form.maintenance_windows || []).map((w) => ({ start: new Date(w.start).toISOString(), end: new Date(w.end).toISOString(), reason: w.reason || '' })),
      escalation: { enabled: !!form.escalation?.enabled, after_minutes: Number(form.escalation?.after_minutes || 15), channel_ids: form.escalation?.channel_ids || [] },
      notify_on_resolve: !!form.notify_on_resolve }
    try { await api(`/notifications/preferences?scope=${scope}`, { method: 'PUT', body }); push({ title: 'Preferences saved', tone: 'success' }); prefs.refresh() }
    catch (e) { setErr(e) } finally { setBusy(false) }
  }
  async function saveChannel() {
    setBusy(true); setErr(null)
    const config = chForm.kind === 'email' ? { recipients: chForm.recipients.split(/[\s,;]+/).filter(Boolean) } : { url: chForm.url }
    try {
      await api(`/notifications/channels?scope=${scope}`, { method: 'POST', body: { kind: chForm.kind, name: chForm.name, config, ...(chForm.secret ? { secret: chForm.secret } : {}) } })
      push({ title: 'Channel created', message: chForm.name, tone: 'success' }); setChForm(null); channels.refresh()
    } catch (e) { setErr(e) } finally { setBusy(false) }
  }
  async function testChannel(c) {
    try { await api(`/notifications/channels/${c.id}/test?scope=${scope}`, { method: 'POST' }); push({ title: 'Test queued', message: 'See Delivery history for the provider-confirmed result.', tone: 'info' }) }
    catch (e) { push({ title: 'Test failed', message: e.message, tone: 'error' }) }
  }
  async function toggleChannel(c) {
    try { await api(`/notifications/channels/${c.id}?scope=${scope}`, { method: 'PUT', body: { enabled: !c.enabled } }); channels.refresh() }
    catch (e) { push({ title: 'Update failed', message: e.message, tone: 'error' }) }
  }
  async function removeChannel() {
    setBusy(true)
    try { await api(`/notifications/channels/${del.id}?scope=${scope}`, { method: 'DELETE' }); setDel(null); channels.refresh(); prefs.refresh() }
    catch (e) { push({ title: 'Delete failed', message: e.message, tone: 'error' }) } finally { setBusy(false) }
  }
  const toggleIn = (list, v) => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v])
  const chs = channels.data || []
  return (
    <div className="space-y-4">
      <PageHeader title="Notification Preferences" description="Where and when alerts are delivered. In-app notifications are always recorded; email and webhooks follow these rules."
        actions={isOperator && <Segmented value={scope} onChange={setScope} label="Scope" options={[{ value: 'tenant', label: 'Selected tenant' }, { value: 'platform', label: 'Platform-wide' }]} />} />
      <Card title="Channels" subtitle="Webhook signing secrets are write-only: stored encrypted and never shown again."
        actions={<button className="btn btn-primary" onClick={() => { setErr(null); setChForm({ kind: 'email', name: '', recipients: '', url: '', secret: '' }) }}><Plus size={14} />Add channel</button>}>
        <DataTable rows={channels.data} loading={channels.loading} error={channels.error} rowKey={(r) => r.id} empty="No channels yet" emptyHint="Add an email or HTTPS webhook channel."
          columns={[
            { key: 'name', header: 'Name', render: (r) => <div><div className="font-medium">{r.name}</div><div className="mono text-[11px] text-muted">{r.id}</div></div> },
            { key: 'kind', header: 'Type', render: (r) => <span className="chip">{r.kind}</span> },
            { key: 'config', header: 'Target', sortable: false, render: (r) => <span className="text-xs">{r.kind === 'email' ? r.config.recipients.join(', ') : r.config.url}{r.has_secret && <span className="chip ml-2">signed</span>}</span> },
            { key: 'enabled', header: 'Enabled', render: (r) => <label className="inline-flex items-center gap-2 text-xs"><input type="checkbox" checked={r.enabled} onChange={() => toggleChannel(r)} aria-label={`Enable ${r.name}`} />{r.enabled ? 'on' : 'off'}</label> },
            { key: 'a', header: '', sortable: false, render: (r) => <div className="flex gap-1"><button className="btn" onClick={() => testChannel(r)} aria-label={`Send test to ${r.name}`}><Send size={13} />Test</button><button className="btn" onClick={() => setDel(r)} aria-label={`Delete ${r.name}`}><Trash2 size={13} /></button></div> },
          ]} />
      </Card>
      <Card title="Delivery policy" actions={<button className="btn btn-primary" disabled={busy || !form} onClick={savePrefs}>{busy ? <Spinner /> : <Save size={14} />}Save preferences</button>}>
        <ErrorBox error={err} />
        {!form ? <LoadingSkeleton rows={4} h={30} /> : (
          <div className="grid gap-5 lg:grid-cols-2">
            <div className="space-y-4">
              <label className="block text-xs">Minimum severity for email / webhook
                <select className="input mt-1" value={form.min_severity} onChange={(e) => setForm({ ...form, min_severity: e.target.value })}>
                  <option value="info">Info and above</option><option value="warning">Warning and above</option><option value="critical">Critical only</option></select></label>
              <fieldset><legend className="label mb-1">Alert categories</legend>
                {CATS.map(([v, l]) => <label key={v} className="mr-4 inline-flex items-center gap-2 text-sm"><input type="checkbox" checked={form.categories.includes(v)} onChange={() => setForm({ ...form, categories: toggleIn(form.categories, v) })} />{l}</label>)}
              </fieldset>
              <fieldset><legend className="label mb-1">Deliver to channels</legend>
                {!chs.length ? <p className="text-xs text-muted">Add a channel first.</p> : chs.map((c) => (
                  <label key={c.id} className="mr-4 inline-flex items-center gap-2 text-sm"><input type="checkbox" checked={form.channel_ids.includes(c.id)} onChange={() => setForm({ ...form, channel_ids: toggleIn(form.channel_ids, c.id) })} />{c.name}</label>))}
              </fieldset>
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={!!form.notify_on_resolve} onChange={(e) => setForm({ ...form, notify_on_resolve: e.target.checked })} />Also notify when alerts resolve</label>
            </div>
            <div className="space-y-4">
              <fieldset><legend className="label mb-1">Quiet hours (UTC) — non-critical email/webhooks are skipped</legend>
                <div className="flex items-center gap-2 text-sm">
                  <input type="time" className="input w-32" aria-label="Quiet hours start" value={form.quiet_hours?.start || ''} onChange={(e) => setForm({ ...form, quiet_hours: { ...(form.quiet_hours || {}), start: e.target.value } })} />
                  to <input type="time" className="input w-32" aria-label="Quiet hours end" value={form.quiet_hours?.end || ''} onChange={(e) => setForm({ ...form, quiet_hours: { ...(form.quiet_hours || {}), end: e.target.value } })} />
                  {form.quiet_hours && <button className="btn" onClick={() => setForm({ ...form, quiet_hours: null })}>Clear</button>}
                </div>
              </fieldset>
              <fieldset><legend className="label mb-1">Maintenance windows — alerts are recorded as suppressed, nothing is sent</legend>
                {(form.maintenance_windows || []).map((w, i) => (
                  <div key={i} className="mb-2 flex flex-wrap items-center gap-2 text-xs">
                    <input type="datetime-local" className="input w-48" aria-label="Window start" value={(w.start || '').slice(0, 16)} onChange={(e) => { const m = [...form.maintenance_windows]; m[i] = { ...w, start: e.target.value }; setForm({ ...form, maintenance_windows: m }) }} />
                    <input type="datetime-local" className="input w-48" aria-label="Window end" value={(w.end || '').slice(0, 16)} onChange={(e) => { const m = [...form.maintenance_windows]; m[i] = { ...w, end: e.target.value }; setForm({ ...form, maintenance_windows: m }) }} />
                    <input className="input w-40" placeholder="reason" value={w.reason || ''} onChange={(e) => { const m = [...form.maintenance_windows]; m[i] = { ...w, reason: e.target.value }; setForm({ ...form, maintenance_windows: m }) }} />
                    <button className="btn" aria-label="Remove window" onClick={() => setForm({ ...form, maintenance_windows: form.maintenance_windows.filter((_, j) => j !== i) })}><Trash2 size={13} /></button>
                  </div>))}
                <button className="btn" onClick={() => setForm({ ...form, maintenance_windows: [...(form.maintenance_windows || []), { start: '', end: '', reason: '' }] })}><Plus size={13} />Add window</button>
              </fieldset>
              <fieldset><legend className="label mb-1">Escalation — unacknowledged firing alerts</legend>
                <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={!!form.escalation?.enabled} onChange={(e) => setForm({ ...form, escalation: { ...form.escalation, enabled: e.target.checked } })} />Escalate after
                  <input type="number" min="1" max="1440" className="input w-20" value={form.escalation?.after_minutes || 15} onChange={(e) => setForm({ ...form, escalation: { ...form.escalation, after_minutes: e.target.value } })} />minutes to:</label>
                <div className="mt-1">{chs.map((c) => (
                  <label key={c.id} className="mr-4 inline-flex items-center gap-2 text-sm"><input type="checkbox" checked={(form.escalation?.channel_ids || []).includes(c.id)} onChange={() => setForm({ ...form, escalation: { ...form.escalation, channel_ids: toggleIn(form.escalation?.channel_ids || [], c.id) } })} />{c.name}</label>))}</div>
              </fieldset>
            </div>
          </div>
        )}
        {form?.updated_at && <p className="mt-3 text-xs text-muted">Last changed by {form.updated_by} at {form.updated_at}</p>}
      </Card>
      <Modal open={!!chForm} onClose={() => setChForm(null)} title="Add notification channel" width={520}
        footer={<><button className="btn" onClick={() => setChForm(null)}>Cancel</button><button className="btn btn-primary" disabled={busy || !chForm?.name} onClick={saveChannel}>{busy && <Spinner />}Create</button></>}>
        {chForm && (
          <div className="grid gap-3">
            <label className="text-xs">Type<select className="input mt-1" value={chForm.kind} onChange={(e) => setChForm({ ...chForm, kind: e.target.value })}><option value="email">Email</option><option value="webhook">HTTPS webhook</option></select></label>
            <label className="text-xs">Name<input className="input mt-1" value={chForm.name} onChange={(e) => setChForm({ ...chForm, name: e.target.value })} /></label>
            {chForm.kind === 'email'
              ? <label className="text-xs">Recipients (comma separated)<input className="input mt-1" value={chForm.recipients} onChange={(e) => setChForm({ ...chForm, recipients: e.target.value })} /></label>
              : <>
                <label className="text-xs">HTTPS URL<input className="input mt-1" placeholder="https://hooks.example.com/nexora" value={chForm.url} onChange={(e) => setChForm({ ...chForm, url: e.target.value })} /></label>
                <label className="text-xs">Signing secret (optional, min 16 chars, write-only)<input type="password" autoComplete="new-password" className="input mt-1" value={chForm.secret} onChange={(e) => setChForm({ ...chForm, secret: e.target.value })} /></label>
              </>}
            <ErrorBox error={err} />
          </div>)}
      </Modal>
      <ConfirmationDialog open={!!del} title="Delete channel" tone="danger" busy={busy} onCancel={() => setDel(null)} onConfirm={removeChannel} confirmLabel="Delete"
        message={`"${del?.name}" will stop receiving notifications; its stored secret is destroyed. Delivery history is kept.`} />
    </div>
  )
}
