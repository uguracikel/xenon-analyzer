import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Derleme çıktısı doğrudan servisin wwwroot klasörüne gider.
// Geliştirme: `npm run dev` → API istekleri çalışan servise (https://localhost:8443) yönlendirilir.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: '../XenonAnalyzer.Service/wwwroot',
    emptyOutDir: true,
    chunkSizeWarningLimit: 1500,
  },
  server: {
    proxy: {
      '/api': { target: 'https://localhost:8443', secure: false, changeOrigin: true },
    },
  },
});
