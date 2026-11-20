import React, { Suspense, lazy, useEffect, useState } from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import './styles/index.css'
import { markSessionExpired, refreshSession, session } from './services/api'
import { initTheme } from './services/theme'
import AppShell from './layouts/AppShell'
import { LoadingSkeleton } from './components/ds'
import Login from './pages/Login'
const ForgotPassword = lazy(() => import('./pages/ForgotPassword'))
const ResetPassword = lazy(() => import('./pages/ResetPassword'))
const AcceptInvite = lazy(() => import('./pages/AcceptInvite'))
const Organizations = lazy(() => import('./pages/Organizations'))
const UsersAccess = lazy(() => import('./pages/UsersAccess'))
const Devices = lazy(() => import('./pages/Devices'))
const Account = lazy(() => import('./pages/Account'))
const Register = lazy(() => import('./pages/Register'))
const VerifyEmail = lazy(() => import('./pages/VerifyEmail'))
const AccessRequests = lazy(() => import('./pages/AccessRequests'))
const RequestAccess = lazy(() => import('./pages/RequestAccess'))
const CommandCenter = lazy(() => import('./pages/CommandCenter'))
const Infrastructure = lazy(() => import('./pages/Infrastructure'))
const SourceDetail = lazy(() => import('./pages/SourceDetail'))
const Network = lazy(() => import('./pages/Network'))
const Security = lazy(() => import('./pages/Security'))
const AIOps = lazy(() => import('./pages/AIOps'))
const Incidents = lazy(() => import('./pages/Incidents'))
const Collectors = lazy(() => import('./pages/Collectors'))
const Privacy = lazy(() => import('./pages/Privacy'))
const Tenants = lazy(() => import('./pages/Tenants'))
const Performance = lazy(() => import('./pages/Performance'))
const SettingsPage = lazy(() => import('./pages/Settings'))
const FleetAnalytics = lazy(() => import('./pages/FleetAnalytics'))
const Alerts = lazy(() => import('./pages/Alerts'))
const AlertRules = lazy(() => import('./pages/AlertRules'))
const NotificationPreferences = lazy(() => import('./pages/NotificationPreferences'))
const NotificationDeliveries = lazy(() => import('./pages/NotificationDeliveries'))

initTheme()

// On a fresh page load the in-memory access token is empty: restore the session from the HttpOnly refresh cookie.
function RequireAuth({ children }) {
  const location = useLocation()
  const [state, setState] = useState(session.token ? 'ok' : 'checking')
  useEffect(() => {
    if (state === 'checking') {
      refreshSession().then((ok) => {
        // a cached profile without a valid refresh cookie means the session expired (not a first visit)
        if (!ok && session.user) { session.clear(); markSessionExpired() }
        setState(ok ? 'ok' : 'anonymous')
      })
    }
  }, [state])
  if (state === 'checking') return <div className="p-6"><LoadingSkeleton rows={6} h={36} /></div>
  return state === 'ok' ? children : <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />
}

// Accounts without an organisation ("applicant") never enter the monitoring app; the backend refuses them anyway.
function MemberOnly({ children }) {
  return session.user?.role === 'applicant' ? <Navigate to="/request-access" replace /> : children
}

// route-level code splitting: each page is its own chunk
const page = (el) => <Suspense fallback={<LoadingSkeleton rows={6} h={36} />}>{el}</Suspense>

// NEXORA SaaS (Tier 2). The Tier-1 Local Collector Console is a separate app (local.html, port 5174).
ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/forgot-password" element={page(<ForgotPassword />)} />
        <Route path="/reset-password" element={page(<ResetPassword />)} />
        <Route path="/accept-invite" element={page(<AcceptInvite />)} />
        <Route path="/register" element={page(<Register />)} />
        <Route path="/verify-email" element={page(<VerifyEmail />)} />
        <Route path="/request-access" element={page(<RequestAccess />)} />
        <Route path="/request-access/:token" element={page(<Register />)} />
        <Route element={<RequireAuth><MemberOnly><AppShell /></MemberOnly></RequireAuth>}>
          <Route index element={page(<CommandCenter />)} />
          <Route path="infrastructure" element={page(<Infrastructure />)} />
          <Route path="infrastructure/:sourceId" element={page(<SourceDetail />)} />
          <Route path="network" element={page(<Network />)} />
          <Route path="security" element={page(<Security />)} />
          <Route path="aiops" element={page(<AIOps />)} />
          <Route path="incidents" element={page(<Incidents />)} />
          <Route path="collectors" element={page(<Collectors />)} />
          <Route path="privacy" element={page(<Privacy />)} />
          <Route path="tenants" element={page(<Tenants />)} />
          <Route path="performance" element={page(<Performance />)} />
          <Route path="settings" element={page(<SettingsPage />)} />
          <Route path="fleet-analytics" element={page(<FleetAnalytics />)} />
          <Route path="alerts" element={page(<Alerts />)} />
          <Route path="alerts/rules" element={page(<AlertRules />)} />
          <Route path="notifications/preferences" element={page(<NotificationPreferences />)} />
          <Route path="notifications/deliveries" element={page(<NotificationDeliveries />)} />
          <Route path="admin/organizations" element={page(<Organizations />)} />
          <Route path="admin/users" element={page(<UsersAccess />)} />
          <Route path="admin/devices" element={page(<Devices />)} />
          <Route path="account" element={page(<Account />)} />
          <Route path="admin/access-requests" element={page(<AccessRequests />)} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  </React.StrictMode>,
)
