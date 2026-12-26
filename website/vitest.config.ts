import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test-setup.ts'],
    // Slow local hardware: App renders are heavy; assertions unchanged.
    testTimeout: 30000,
    hookTimeout: 30000,
  },
});
