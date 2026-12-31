import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    globals: true,
    pool: "threads",
    hookTimeout: 60000,
    testTimeout: 60000,
    server: {
      deps: {
        // This tells Vitest to fix the missing extensions for this specific library on the fly
        inline: [/@majikah\\/majik-key/, /@majikah\\/majik-contact/],
      },
    },
    coverage: {
      provider: "v8",
      reportsDirectory: "./coverage",
      reporter: ["text", "json-summary", "lcov"],
      include: [
        "src/core/cbor/deterministic.ts",
        "src/core/security/untrusted-input.ts",
        "src/core/signature/validator.ts",
        "src/protocol/v2/mjksmap.ts",
        "src/protocol/v3/signature.ts",
        "src/protocol/v3/envelope.ts",
      ],
      thresholds: {
        lines: 60,
        statements: 60,
        functions: 55,
        branches: 45,
        perFile: {
          lines: 40,
          statements: 40,
          functions: 35,
          branches: 25,
        },
      },
    },
  },
});
