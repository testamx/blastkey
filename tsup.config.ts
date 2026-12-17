import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/cli.ts', 'src/index.ts'],
  format: ['esm'],
  target: 'node20',
  dts: { entry: 'src/index.ts' },
  clean: true,
  // keep the AWS SDK external so the core install stays usable; it is only needed for --verify
  external: ['@aws-sdk/client-sts', '@aws-sdk/client-iam'],
  banner: { js: '#!/usr/bin/env node' },
});
