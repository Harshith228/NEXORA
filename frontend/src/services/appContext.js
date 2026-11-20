// Which of the three NEXORA web applications this bundle is. Set per Vite config (define) — one codebase,
// three independent builds:  app = SaaS Orchestrator (5173) · collector = NEXORA Collector (5174) · onboard (5175)
export const APP = import.meta.env.VITE_NEXORA_APP || 'app'

const env = import.meta.env
export const ONBOARD_URL = (env.VITE_ONBOARD_URL || 'http://localhost:5175').replace(/\/$/, '')
export const APP_URLS = {
  app: (env.VITE_APP_URL || 'http://localhost:5173').replace(/\/$/, ''),
  collector: (env.VITE_COLLECTOR_APP_URL || 'http://localhost:5174').replace(/\/$/, ''),
  onboard: ONBOARD_URL,
}
export const APP_NAMES = { app: 'NEXORA SaaS Orchestrator', collector: 'NEXORA Collector', onboard: 'NEXORA' }
