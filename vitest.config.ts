import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [
    {
      name: 'strip-shebang-for-vitest',
      enforce: 'pre',
      transform(code, id) {
        if (id.endsWith('.mjs') && code.startsWith('#!')) {
          return { code: code.replace(/^#![^\n]*\r?\n/, '\n'), map: null };
        }
        return null;
      },
    },
  ],
  test: {
    environment: 'node',
    include: ['tests/**/*.spec.ts'],
    testTimeout: 60_000,
  },
});
