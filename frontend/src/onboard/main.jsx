import React, { Suspense, lazy, useEffect } from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter, Navigate, Route, Routes, useNavigate } from 'react-router-dom'
import { MotionConfig } from 'framer-motion'
import '../styles/index.css'
import { initTheme } from '../services/theme'
import { logout, refreshSession, session } from '../services/api'
import { LoadingSkeleton } from '../components/ds'
import { ToastProvider } from '../components/Toast'
import Login from '../pages/Login'
import Continue from './Continue'

// NEXORA unified onboarding — the single entry point (sign in, create account, request access, invitations,
// password reset). After sign-in it hands the user to the SaaS Orchestrator or the NEXORA Collector.
const Register = lazy(() => import('../pages/Register'))
const ForgotPassword = lazy(() => import('../pages/ForgotPassword'))
const ResetPassword = lazy(() => import('../pages/ResetPassword'))
const AcceptInvite = lazy(() => import('../pages/AcceptInvite'))
const VerifyEmail = lazy(() => import('../pages/VerifyEmail'))
const RequestAccess = lazy(() => import('../pages/RequestAccess'))

initTheme()
const page = (el) => <Suspense fallback={<div className="p-6"><LoadingSkeleton rows={4} h={36} /></div>}>{el}</Suspense>

/** /logout: end the onboarding session too (applications send users here after signing out). */
function Logout() {
  const nav = useNavigate()
  useEffect(() => {
    (async () => {
      if (session.token || await refreshSession()) await logout()
      session.clear()
      nav('/login', { replace: true, state: { notice: 'You are signed out.' } })
    })()
  }, [nav])
  return <div className="p-6"><LoadingSkeleton rows={2} h={36} /></div>
}

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <MotionConfig reducedMotion="user">
      <ToastProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/" element={<Navigate to="/continue" replace />} />
            <Route path="/login" element={<Login />} />
            <Route path="/continue" element={<Continue />} />
            <Route path="/logout" element={<Logout />} />
            <Route path="/register" element={page(<Register />)} />
            <Route path="/forgot-password" element={page(<ForgotPassword />)} />
            <Route path="/reset-password" element={page(<ResetPassword />)} />
            <Route path="/accept-invite" element={page(<AcceptInvite />)} />
            <Route path="/verify-email" element={page(<VerifyEmail />)} />
            <Route path="/request-access" element={page(<RequestAccess />)} />
            <Route path="/request-access/:token" element={page(<Register />)} />
            <Route path="*" element={<Navigate to="/continue" replace />} />
          </Routes>
        </BrowserRouter>
      </ToastProvider>
    </MotionConfig>
  </React.StrictMode>,
)
