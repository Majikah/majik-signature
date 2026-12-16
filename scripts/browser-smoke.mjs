import { createServer } from "vite";
import { spawnSync } from "node:child_process";

const chrome = process.env.CHROME_BIN || "google-chrome";
const server = await createServer({
  configFile: false,
  root: process.cwd(),
  server: { host: "127.0.0.1", port: 4173, strictPort: true },
});
try {
  await server.listen();
  const result = spawnSync(chrome, [
    "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
    "--virtual-time-budget=45000", "--dump-dom",
    "http://127.0.0.1:4173/test/browser/index.html",
  ], { encoding: "utf8", timeout: 60000 });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`Chrome failed:\n${result.stderr}`);
  if (!result.stdout.includes('data-status="passed"')) {
    throw new Error(`Browser smoke test failed:\n${result.stdout}\n${result.stderr}`);
  }
  console.log("Browser integration smoke test passed.");
} finally {
  await server.close();
}
