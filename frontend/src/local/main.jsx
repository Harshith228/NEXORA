import React, { Suspense, lazy } from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { MotionConfig } from 'framer-motion'
import '../styles/index.css'
import { initTheme } from '../services/theme'
import { ToastProvider } from '../components/Toast'
import { LoadingSkeleton } from '../components/ds'
import { AuthCallback, RequireSession, StartLogin, ToOnboard } from '../components/handoffRoutes'
import CollectorShell from './CollectorShell'
import { OnboardCollector, Overview } from './CloudPages'

// NEXORA Collector (collector.nexora.com; dev port 5174) — customer-facing collector management.
//  * cloud plane: onboarding, enrollment tokens, registered collectors (SaaS API, collector-scoped session)
//  * local plane: the agent's own panels on the customer network (raw data never goes through the SaaS)
// Sign-in happens on the unified onboarding site; this app only completes the one-time-code handoff.
const Devices = lazy(() => import('../pages/Devices'))
const AgentPage = lazy(() => import('./AgentPage'))
const LocalConsoleApp = lazy(() => import('./LocalConsoleApp'))

initTheme()
const page = (el) => <Suspense fallback={<LoadingSkeleton rows={5} h={40} />}>{el}</Suspense>

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <MotionConfig reducedMotion="user">
      <ToastProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<StartLogin />} />
            <Route path="/auth/start" element={<StartLogin />} />
            <Route path="/auth/callback" element={<AuthCallback />} />
            <Route path="/register" element={<ToOnboard />} />
            <Route path="/local/:collectorId" element={<RequireSession>{page(<LocalConsoleApp />)}</RequireSession>} />
            <Route element={<RequireSession><CollectorShell /></RequireSession>}>
              <Route index element={<Overview />} />
              <Route path="onboarding" element={<OnboardCollector />} />
              <Route path="devices" element={page(<Devices />)} />
              <Route path="agent" element={page(<AgentPage />)} />
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </ToastProvider>
    </MotionConfig>
  </React.StrictMode>,
)
