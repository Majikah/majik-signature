import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const root = process.cwd();
const temp = await mkdtemp(join(tmpdir(), "majik-signature-package-"));
const run = (command, args, cwd = root) => {
  const result = spawnSync(command, args, { cwd, encoding: "utf8", env: process.env });
  if (result.status !== 0) throw new Error(`${command} ${args.join(" ")} failed:\n${result.stdout}\n${result.stderr}`);
  return result.stdout;
};

try {
  run("npm", ["pack", "--json", "--pack-destination", temp]);
  const { readdir } = await import("node:fs/promises");
  const tarball = join(temp, (await readdir(temp)).find((name) => name.endsWith(".tgz")));
  await writeFile(join(temp, "package.json"), JSON.stringify({ private: true, type: "module" }));
  run("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", tarball], temp);

  await writeFile(join(temp, "consumer.ts"), `
import { MajikSignature, type SignatureInput } from "@majikah/majik-signature";
import * as V1 from "@majikah/majik-signature/v1";
import * as V2 from "@majikah/majik-signature/v2";
import * as V3 from "@majikah/majik-signature/v3";
import * as Profiles from "@majikah/majik-signature/profiles";
import * as Experimental from "@majikah/majik-signature/experimental";
import * as Cbor from "@majikah/majik-signature/cbor";
import * as Stamp from "@majikah/majik-signature/experimental/stamp";
import * as ProtocolHandler from "@majikah/majik-signature/protocol-handler";
import * as EnvelopeHandler from "@majikah/majik-signature/envelope-handler";
import * as Utils from "@majikah/majik-signature/utils";
import * as Implementations from "@majikah/majik-signature/implementations";
import type { MajikSignatureRecordContract } from "@majikah/majik-signature/implementations/contracts";
const value: SignatureInput | undefined = undefined;
type Contract = MajikSignatureRecordContract<3, string, unknown, unknown>;
const contractValue: Contract | undefined = undefined;
const explicitV3 = new V3.MajikSignatureV3();
const deterministicEncoder = V3.encodeDeterministicCBOR;
void [MajikSignature, MajikSignature.v3, explicitV3, deterministicEncoder, V1, V2, V3, Profiles, Experimental, Cbor, Stamp, ProtocolHandler, EnvelopeHandler, Utils, Implementations, value, contractValue];
`);
  run(process.execPath, [
    resolve(root, "node_modules/typescript/bin/tsc"),
    "--noEmit", "--strict", "--skipLibCheck", "--target", "ES2022",
    "--module", "NodeNext", "--moduleResolution", "NodeNext", "consumer.ts",
  ], temp);
  run(process.execPath, [join(temp, "node_modules/@majikah/majik-signature/dist/cli.js"), "--help"], temp);
  console.log("Installed package consumer smoke test passed.");
} finally {
  await rm(temp, { recursive: true, force: true });
}
