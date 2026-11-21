import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import fs from 'node:fs'
import https from 'node:https'
import path from 'node:path'

// NEXORA Collector (collector.nexora.com; dev port 5174) — a SEPARATE app from the SaaS Orchestrator.
//  /api               -> NEXORA SaaS, CA-verified HTTPS (cloud plane: enrollment, registrations; collector-scoped
//                        session — the server refuses SaaS Orchestrator APIs for it)
//  /agent, /collector -> collector processes on 127.0.0.1 only (local plane: raw vs redacted, egress proof). These
//                        local routes exist ONLY here; the SaaS Orchestrator has no route to them.
// Start: npm run dev:local
// serve local.html (not index.html) for every page route of this app
function localHtml() {
  return {
    name: 'nexora-local-html',
    configureServer(server) {
      server.middlewares.use((req, _res, next) => {
        if (req.method === 'GET' && req.headers.accept?.includes('text/html')) req.url = '/local.html'
        next()
      })
    },
  }
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const target = env.NEXORA_SAAS_URL || 'https://localhost:8443'
  const caPath = path.resolve(__dirname, env.NEXORA_CA_CERT || '../certificates/ca.pem')
  const ca = fs.existsSync(caPath) ? fs.readFileSync(caPath) : undefined
  return {
  plugins: [localHtml(), react(), tailwindcss()],
  appType: 'spa',
  cacheDir: 'node_modules/.vite-collector',
  define: { 'import.meta.env.VITE_NEXORA_APP': JSON.stringify('collector') },
  build: { outDir: 'dist-local', rollupOptions: { input: path.resolve(__dirname, 'local.html') } },
  server: {
    port: 5174,
    strictPort: true,
    open: false,
    headers: { 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer' },
    proxy: {
      '/api': { target, changeOrigin: true, secure: true, agent: new https.Agent({ ca }) },
      '/agent': { target: env.NEXORA_AGENT_URL || 'http://127.0.0.1:5000', rewrite: (p) => p.replace(/^\/agent/, '') },
      '/collector/col-alpha-01': { target: 'http://127.0.0.1:9101', rewrite: (p) => p.replace(/^\/collector\/col-alpha-01/, '') },
      '/collector/col-beta-01': { target: 'http://127.0.0.1:9102', rewrite: (p) => p.replace(/^\/collector\/col-beta-01/, '') },
      '/collector/col-gamma-01': { target: 'http://127.0.0.1:9103', rewrite: (p) => p.replace(/^\/collector\/col-gamma-01/, '') },
    },
  },
  preview: { port: 5174 },
  }
})
