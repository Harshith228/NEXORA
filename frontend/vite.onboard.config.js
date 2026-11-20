import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import fs from 'node:fs'
import https from 'node:https'
import path from 'node:path'

// NEXORA unified onboarding (onboard.nexora.com; dev port 5175) — the single sign-in / registration entry point.
// It talks only to the identity / auth / registration APIs of the SaaS (HTTPS, CA-verified dev proxy) and hands
// signed-in users to the SaaS Orchestrator or the NEXORA Collector with a one-time code.
function onboardHtml() {
  return {
    name: 'nexora-onboard-html',
    configureServer(server) {
      server.middlewares.use((req, _res, next) => {
        if (req.method === 'GET' && req.headers.accept?.includes('text/html')) req.url = '/onboard.html'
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
    plugins: [onboardHtml(), react(), tailwindcss()],
    appType: 'spa',
    cacheDir: 'node_modules/.vite-onboard',
    define: { 'import.meta.env.VITE_NEXORA_APP': JSON.stringify('onboard') },
    build: { outDir: 'dist-onboard', rollupOptions: { input: path.resolve(__dirname, 'onboard.html') } },
    server: {
      port: 5175,
      strictPort: true,
      headers: SECURITY_HEADERS,
      proxy: { '/api': { target, changeOrigin: true, secure: true, agent: new https.Agent({ ca }) } },
    },
    preview: { port: 5175 },
  }
})

export const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
}
