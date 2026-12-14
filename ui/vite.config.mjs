import { defineConfig } from 'vite'
import { svelte } from '@sveltejs/vite-plugin-svelte'
import tailwindcss from '@tailwindcss/vite'
import path from 'node:path'

export default defineConfig({
  plugins: [svelte(), tailwindcss()],
  root: import.meta.dirname,
  base: '/',
  resolve: {
    alias: {
      $lib: path.resolve(import.meta.dirname, 'lib'),
      $components: path.resolve(import.meta.dirname, 'components'),
    },
  },
  build: {
    outDir: path.resolve(import.meta.dirname, 'dist'),
    emptyOutDir: true,
    target: 'es2022',
    sourcemap: false,
  },
  server: {
    port: 5175,
    strictPort: true,
    proxy: {
      '/v1': { target: 'http://127.0.0.1:18422', changeOrigin: false },
      '/mcp': { target: 'http://127.0.0.1:18422', changeOrigin: false },
      '/events': { target: 'http://127.0.0.1:18422', changeOrigin: false },
    },
  },
})
