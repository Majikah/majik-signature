import { MajikKey } from "@majikah/majik-key";
import { MajikSignature } from "../../src/index.js";

const result = document.querySelector<HTMLElement>("#result");
if (!result) throw new Error("Browser smoke-test result element is missing");

async function run(): Promise<void> {
  if (!globalThis.crypto?.subtle || typeof globalThis.crypto.getRandomValues !== "function") {
    throw new Error("Web Crypto APIs are unavailable in this browser");
  }
  const mnemonic = MajikKey.generateMnemonic();
  const key = await MajikKey.create(mnemonic, "browser-smoke-passphrase", "Browser smoke key");
  const content = new TextEncoder().encode("Majik Signature browser integration");
  const signature = await MajikSignature.sign(content, key);
  const signer = MajikSignature.expectedSignerFromKey(key);
  const verification = await MajikSignature.verify(content, signature, signer);
  if (!verification.valid) throw new Error(verification.reason ?? "Browser verification failed");
  result.dataset.status = "passed";
  result.textContent = "PASS: browser Web Crypto, V2 signing, and V2 verification";
}

run().catch((error: unknown) => {
  result.dataset.status = "failed";
  result.textContent = error instanceof Error ? error.stack ?? error.message : String(error);
});
