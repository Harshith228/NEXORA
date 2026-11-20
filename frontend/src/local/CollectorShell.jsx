import { useEffect, useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { Cloud, ExternalLink, KeyRound, LayoutDashboard, LogOut, Rocket, ServerCog, ShieldCheck, Terminal } from 'lucide-react'
import { api, logout, session } from '../services/api'
import { APP_URLS, ONBOARD_URL } from '../services/appContext'
import { ThemeToggle } from '../components/ui'
import { COLLECTORS } from './api'

const NAV = [
  { group: 'Collector management', note: 'NEXORA cloud · your organisation only', items: [
    { to: '/', label: 'Overview', Icon: LayoutDashboard, end: true },
    { to: '/onboarding', label: 'Onboard a collector', Icon: Rocket },
    { to: '/devices', label: 'Devices & enrollment', Icon: KeyRound },
  ] },
  { group: 'Local agent', note: 'customer network · raw data stays here', items: [
    { to: '/agent', label: 'Customer agent', Icon: ShieldCheck },
    ...COLLECTORS.map((c) => ({ to: `/local/${c.id}`, label: `Simulator · ${c.label}`, Icon: Terminal })),
  ] },
]

export default function CollectorShell() {
  const nav = useNavigate()
  const user = session.user
  const operator = user?.role === 'platform_operator'
  const [orgs, setOrgs] = useState([])
  const [tenant, setTenant] = useState(session.tenant)
  useEffect(() => {
    api('/collector-app/organizations', { expect: 'array' }).then((o) => {
      setOrgs(o)
      if (operator && o.length && !o.some((x) => x.id === session.tenant)) { session.setTenant(o[0].id); setTenant(o[0].id) }
    }).catch(() => setOrgs([]))
  }, [operator])
  const orgName = operator ? orgs.find((o) => o.id === tenant)?.name : orgs[0]?.name
  return (
    <div className="flex min-h-full flex-col bg-console">
      <header className="sticky top-0 z-30 flex flex-wrap items-center gap-3 border-b border-local/40 bg-console/90 px-4 py-3 backdrop-blur sm:px-6">
        <ServerCog className="text-local" size={20} aria-hidden />
        <div className="min-w-0">
          <div className="text-sm font-semibold text-local sm:text-base">NEXORA Collector</div>
          <div className="text-[11px] text-muted">Collector onboarding & local data protection · separate from the SaaS Orchestrator</div>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          {operator ? (
            <label className="text-xs text-muted">Organisation{' '}
              <select className="rounded-lg border border-line bg-panel px-2 py-1 text-xs text-text" value={tenant || ''}
                onChange={(e) => { session.setTenant(e.target.value); setTenant(e.target.value); nav(0) }}>
                {orgs.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
              </select>
            </label>
          ) : orgName && <span className="chip">{orgName}</span>}
          <a className="btn" href={`${APP_URLS.app}/auth/start`} title="Open the SaaS Orchestrator"><Cloud size={14} />SaaS Orchestrator<ExternalLink size={12} /></a>
          <ThemeToggle />
          <button className="btn" onClick={async () => { await logout(); window.location.assign(`${ONBOARD_URL}/logout`) }}
            title={user?.email || user?.username}><LogOut size={14} />Sign out</button>
        </div>
      </header>
      <div className="flex flex-1 flex-col lg:flex-row">
        <nav className="border-b border-line p-3 lg:w-64 lg:shrink-0 lg:border-b-0 lg:border-r" aria-label="Collector navigation">
          {NAV.map((g) => (
            <div key={g.group} className="mb-4">
              <div className="label px-2">{g.group}</div>
              <div className="px-2 pb-1 text-[10px] text-muted">{g.note}</div>
              <div className="flex flex-wrap gap-1 lg:flex-col">
                {g.items.map(({ to, label, Icon, end }) => (
                  <NavLink key={to} to={to} end={end}
                    className={({ isActive }) => `flex items-center gap-2 rounded-lg px-3 py-2 text-sm ${isActive ? 'bg-local/15 text-local' : 'text-muted hover:bg-panel hover:text-text'}`}>
                    <Icon size={15} aria-hidden />{label}
                  </NavLink>))}
              </div>
            </div>))}
        </nav>
        <main className="min-w-0 flex-1 p-4 sm:p-6"><Outlet /></main>
      </div>
    </div>
  )
}
