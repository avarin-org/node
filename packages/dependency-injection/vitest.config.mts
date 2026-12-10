import swc from "unplugin-swc";
import type { ViteUserConfigFnObject } from "vitest/config";
import { defineConfig } from "vitest/config";

const vitestConfig: ViteUserConfigFnObject = defineConfig(() => ({
  cacheDir: "../../node_modules/.vite/packages/dependency-injection",
  plugins: [
    swc.vite({
      exclude: [],
      module: { type: "es6" },
      swcrc: false,
    }),
  ],
  root: import.meta.dirname,
  test: {
    coverage: {
      enabled: true,
      exclude: ["**/dist/**", "**/node_modules/**"],
      provider: "v8" as const,
      reportOnFailure: true,
      reporter: ["html"],
      reportsDirectory: "./test-output/vitest/coverage",
    },
    environment: "node",
    include: ["{src,tests}/**/*.{test,spec}.{js,mjs,cjs,ts,mts,cts,jsx,tsx}"],
    name: "dependency-injection",
    reporters: ["default"],
    setupFiles: ["./vitest.setup.mts"],
    watch: false,
  },
}));

export default vitestConfig;
