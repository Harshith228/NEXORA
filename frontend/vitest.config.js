import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

// Component / unit tests (jsdom). Browser end-to-end tests live in e2e/ and run with Playwright.
export default defineConfig({
  plugins: [react()],
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.{js,jsx}'],
  },
})
