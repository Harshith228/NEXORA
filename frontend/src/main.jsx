import React, { Suspense, lazy, useEffect, useState } from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import './styles/index.css'
import { session } from './services/api'
import { AuthCallback, RequireSession, StartLogin, ToOnboard } from './components/handoffRoutes'
import { APP_URLS } from './services/appContext'
import { initTheme } from './services/theme'
import AppShell from './layouts/AppShell'
import { LoadingSkeleton } from './components/ds'
const Organizations = lazy(() => import('./pages/Organizations'))
const UsersAccess = lazy(() => import('./pages/UsersAccess'))
const Account = lazy(() => import('./pages/Account'))
const AccessRequests = lazy(() => import('./pages/AccessRequests'))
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
// Sign-in lives on the unified onboarding site; this app restores its own session or starts the handoff.
const RequireAuth = RequireSession

/** Collector management moved to the NEXORA Collector application (strict split). */
function ToCollectorApp() {
  useEffect(() => { window.location.replace(`${APP_URLS.collector}/devices`) }, [])
  return <div className="p-6 text-sm text-muted">Opening NEXORA Collector…</div>
}

// Accounts without an organisation ("applicant") never enter the monitoring app; the backend refuses them anyway.
function MemberOnly({ children }) {
  return session.user?.role === 'applicant' ? <ToOnboard /> : children
}

// route-level code splitting: each page is its own chunk
const page = (el) => <Suspense fallback={<LoadingSkeleton rows={6} h={36} />}>{el}</Suspense>

// NEXORA SaaS (Tier 2). The Tier-1 Local Collector Console is a separate app (local.html, port 5174).
ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter>
      <Routes>
        {/* sign-in & account pages belong to the unified onboarding site */}
        <Route path="/login" element={<StartLogin />} />
        <Route path="/auth/start" element={<StartLogin />} />
        <Route path="/auth/callback" element={<AuthCallback />} />
        {['/forgot-password', '/reset-password', '/accept-invite', '/register', '/verify-email', '/request-access',
          '/request-access/:token'].map((p) => <Route key={p} path={p} element={<ToOnboard />} />)}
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
          <Route path="admin/devices" element={<ToCollectorApp />} />
          <Route path="account" element={page(<Account />)} />
          <Route path="admin/access-requests" element={page(<AccessRequests />)} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  </React.StrictMode>,
)
