#!/usr/bin/env node

/**
 * src/cli.ts
 */

import { Command } from "commander";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

import {
  runCanSign,
  runInspect,
  runSeal,
  runSign,
  runVerify,
} from "./cli-core/operations.js";

import { printFailure, printJsonResult, printResult } from "./cli-core/output.js";

import { getPackageVersion } from "./cli-core/io.js";

import type {
  CanSignCliOptions,
  InspectCliOptions,
  SealCliOptions,
  SignCliOptions,
  VerifyCliOptions,
} from "./cli-core/types.js";

function parseCsv(value: string): string[] {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function collectValue(value: string, previous: string[]): string[] {
  return [...previous, value];
}

function parsePositiveInteger(value: string): number {
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error("Expected a positive safe integer.");
  }
  return parsed;
}

function failUsage(message: string): never {
  console.error(`✘ ${message}`);
  process.exitCode = 2;
  throw new Error(message);
}

function normalizeSignOptions(
  input: string,
  options: Record<string, any>,
): SignCliOptions {
  const map = Boolean(options.map || options.mjksmap || options.asMap);

  const cosignMap = options.cosign ?? options.cosignMap;

  if (options.v1 && options.v2) failUsage("--v1 and --v2 cannot be combined.");
  if (options.v1 && (options.algorithm?.length || options.hashAlgorithm)) {
    failUsage("--algorithm and --hash-algorithm require the v2 protocol.");
  }
  if (options.v1 && (options.requiredSigner?.length || options.quorum !== undefined)) {
    failUsage("--required-signer and --quorum require the v2 protocol.");
  }
  if (cosignMap && (options.requiredSigner?.length || options.quorum !== undefined)) {
    failUsage("--required-signer and --quorum can only be set when creating a new V2 envelope, not while co-signing an existing map.");
  }

  if (map && options.detached) {
    failUsage("--map and --detached cannot be combined.");
  }

  if (map && cosignMap) {
    failUsage("--map and --cosign cannot be combined.");
  }

  if (options.detached && cosignMap) {
    failUsage("--detached and --cosign cannot be combined.");
  }

  if (options.bundle && !map && !cosignMap) {
    failUsage("--bundle requires --map or --cosign.");
  }

  if (options.tsaToken && !options.detached && !(options.v1 && cosignMap)) {
    failUsage("--tsa-token requires single-file --detached signing for v2; legacy v1 cosign may still use it with --v1.");
  }

  if (options.allowKey.length > 0 && cosignMap) {
    failUsage("--allow-key cannot be used with --cosign.");
  }

  let mode: "embedded" | "detached" | "map" | "cosign-map";

  if (cosignMap) {
    mode = "cosign-map";
  } else if (map) {
    mode = "map";
  } else if (options.detached) {
    mode = "detached";
  } else {
    mode = "embedded";
  }

  return {
    input,
    keyPath: options.key,
    mode,
    output: options.output,
    contentType: options.contentType,
    timestamp: options.timestamp,
    validUntil: options.validUntil,
    allowKeyPaths: options.allowKey ?? [],
    ...(options.requiredSigner?.length ? { requiredSignerIds: options.requiredSigner } : {}),
    ...(options.quorum !== undefined ? { quorumSize: options.quorum } : {}),
    schemaVersion: options.v1 ? 1 as const : 2 as const,
    ...(options.algorithm?.length ? { algorithms: options.algorithm } : {}),
    ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
    continueOnError: Boolean(options.continueOnError),
    bundle: Boolean(options.bundle),
    seal: Boolean(options.seal),
    tsaTokenPath: options.tsaToken,
    overwrite: Boolean(options.overwrite),
    json: Boolean(options.json),
    cosignMapPath: cosignMap,
  };
}

/**
 * Build the Commander application.
 *
 * This is deliberately exported so Vitest can exercise the actual CLI
 * parser without spawning a second Node process.
 */
export function createProgram(version = "test"): Command {
  const program = new Command();

  program
    .name("mjksig")
    .description(
      "Majik Signature CLI — algorithm-agile V2 by default, with explicit legacy V1 compatibility for signing, verification, and sealing.",
    )
    .version(version)
    .showHelpAfterError()
    .showSuggestionAfterError();

  program
    .command("sign <input>")
    .description("Sign a file or folder with V2 by default; use --v1 for legacy V1 output.")
    .requiredOption(
      "-k, --key <path>",
      "Majik Key JSON backup used for signing.",
    )
    .option("-o, --output <path>", "Output file or output directory.")
    .option("--v2", "Explicitly select the default v2 protocol.")
    .option("--v1", "Write a legacy v1 signature/envelope.")
    .option("--algorithm <keyId>", "Registered V2 signature key ID; repeat to select multiple. Defaults to Ed25519 + ML-DSA-87.", collectValue, [])
    .option("--hash-algorithm <hashId>", "Registered V2 content-hash ID; defaults to hash:sha-256.")
    .option("--detached", "Write a detached .mjksig envelope instead of embedding it.")
    .option("--map", "Create an MJKSMAP manifest for a directory.")
    .option("--mjksmap", "Alias for --map.")
    .option("--as-map", "Alias for --map.")
    .option("--cosign <path>", "Co-sign an existing MJKSMAP using the input directory.")
    .option("--cosign-map <path>", "Alias for --cosign.")
    .option("--bundle", "Create a ZIP bundle alongside a map.")
    .option("--seal", "Seal the envelope or envelopes created by this operation.")
    .option("--content-type <mime>", "Content MIME type recorded in signature metadata.")
    .option("--timestamp <iso>", "Explicit ISO 8601 signature/seal timestamp.")
    .option("--valid-until <iso>", "Expiration timestamp recorded in signature metadata.")
    .option(
      "--allow-key <path>",
      "Additional Majik Key JSON authorized by the initial signer; repeatable.",
      collectValue,
      [],
    )
    .option(
      "--required-signer <fingerprint>",
      "Signer fingerprint that must sign; repeat to require multiple identities (V2 only).",
      collectValue,
      [],
    )
    .option("--quorum <minimumSigners>", "Minimum distinct signer count required by the V2 policy.", parsePositiveInteger)
    .option("--tsa-token <path>", "Pre-issued Majik Timestamp token JSON; V2 supports one detached file.")
    .option("--continue-on-error", "Continue batch processing after individual file failures.")
    .option("--overwrite", "Allow replacing an existing separate output.")
    .option("--json", "Print the structured operation result as JSON.")
    .action(async (input: string, options: Record<string, any>) => {
      const normalized = normalizeSignOptions(input, options);

      try {
        const response = await runSign(normalized);

        if (normalized.json) {
          printJsonResult(response);
        } else {
          printResult(response);
        }

        process.exitCode = response.ok ? 0 : 1;
      } catch (error) {
        printFailure(error);
        process.exitCode = 1;
      }
    });

  program
    .command("verify <input>")
    .description("Verify an embedded signature, detached .mjksig, or MJKSMAP. V2 parsing is the default; use --v1 for legacy-only verification.")
    .option("-k, --key <path>", "Optional Majik Key JSON backup used to pin one trusted signer.")
    .option(
      "--trusted-signer <path>",
      "Public-key-only ExpectedSignerV2 JSON descriptor; repeat for each trusted signer.",
      collectValue,
      [],
    )
    .option(
      "--require-trusted",
      "Fail unless every signature is verified against a caller-supplied trusted public key.",
    )
    .option(
      "--required-signer <fingerprint>",
      "Additional signer identity that must be present; repeat for multiple identities.",
      collectValue,
      [],
    )
    .option("--quorum <minimumSigners>", "Additional minimum count of distinct verified signers.", parsePositiveInteger)
    .option("--detached <path>", "Detached .mjksig envelope to verify against the input file.")
    .option("--map <path>", "MJKSMAP manifest used to verify the input directory.")
    .option(
      "--order <signers>",
      "Comma-separated signer fingerprints.",
      parseCsv,
      [],
    )
    .option("--strict", "Require --order to match the full chronological signer sequence.")
    .option("--v2", "Explicitly select the default V2 verifier.")
    .option("--v1", "Use the legacy V1-only verifier.")
    .option("--json", "Print the structured verification result as JSON.")
    .action(async (input: string, options: Record<string, any>) => {
      if (options.v1 && options.v2) failUsage("--v1 and --v2 cannot be combined.");
      if (options.map && options.detached) failUsage("--map and --detached cannot be combined.");
      if (options.strict && !(options.order?.length)) failUsage("--strict requires --order.");
      if (options.v1 && (options.trustedSigner?.length || options.requireTrusted || options.requiredSigner?.length || options.quorum !== undefined)) {
        failUsage("--trusted-signer, --require-trusted, --required-signer, and --quorum require V2 verification.");
      }
      if (options.requireTrusted && !options.key && !(options.trustedSigner?.length)) {
        failUsage("--require-trusted requires --key or at least one --trusted-signer.");
      }
      const normalized: VerifyCliOptions = {
        schemaVersion: options.v1 ? 1 as const : 2 as const,
        input,
        keyPath: options.key,
        trustedSignerPaths: options.trustedSigner ?? [],
        requireTrusted: Boolean(options.requireTrusted),
        ...(options.requiredSigner?.length ? { requiredSignerIds: options.requiredSigner } : {}),
        ...(options.quorum !== undefined ? { quorumSize: options.quorum } : {}),
        detachedPath: options.detached,
        mapPath: options.map,
        order: options.order ?? [],
        strict: Boolean(options.strict),
        json: Boolean(options.json),
      };

      try {
        const response = await runVerify(normalized);

        if (normalized.json) {
          printJsonResult(response);
        } else {
          printResult(response);
        }

        process.exitCode = response.ok ? 0 : 1;
      } catch (error) {
        printFailure(error);
        process.exitCode = 1;
      }
    });

  program
    .command("seal <input>")
    .description("Seal an existing embedded signature envelope or detached .mjksig; V2 is the default.")
    .requiredOption(
      "-k, --key <path>",
      "Majik Key JSON backup used to apply the seal.",
    )
    .option("-o, --output <path>", "Optional output path; defaults to updating the input artifact in place.")
    .option("--timestamp <iso>", "Explicit ISO 8601 seal timestamp.")
    .option("--hash-algorithm <hashId>", "V2 seal commitment hash ID; defaults to hash:sha3-512.")
    .option("--v1", "Seal a legacy V1 envelope.")
    .option("--v2", "Explicitly select the default V2 seal.")
    .option("--overwrite", "Allow replacing an existing separate output.")
    .option("--json", "Print the structured seal result as JSON.")
    .action(async (input: string, options: Record<string, any>) => {
      if (options.v1 && options.v2) failUsage("--v1 and --v2 cannot be combined.");
      if (options.v1 && options.hashAlgorithm) failUsage("--hash-algorithm requires the v2 protocol.");
      const normalized: SealCliOptions = {
        schemaVersion: options.v1 ? 1 as const : 2 as const,
        input,
        keyPath: options.key,
        output: options.output,
        timestamp: options.timestamp,
        hashAlgorithm: options.hashAlgorithm,
        overwrite: Boolean(options.overwrite),
        json: Boolean(options.json),
      };

      try {
        const response = await runSeal(normalized);

        if (normalized.json) {
          printJsonResult(response);
        } else {
          printResult(response);
        }

        process.exitCode = response.ok ? 0 : 1;
      } catch (error) {
        printFailure(error);
        process.exitCode = 1;
      }
    });

  program
    .command("can-sign <input>")
    .description("Check whether a Majik Key is permitted to sign a file.")
    .requiredOption("-k, --key <path>", "Majik Key JSON backup to test.")
    .option("--json", "Print the structured permission result as JSON.")
    .action(async (input: string, options: Record<string, any>) => {
      const normalized: CanSignCliOptions = {
        input,
        keyPath: options.key,
        json: Boolean(options.json),
      };

      try {
        const response = await runCanSign(normalized);

        if (normalized.json) {
          printJsonResult(response);
        } else {
          printResult(response);
        }

        process.exitCode = response.ok ? 0 : 1;
      } catch (error) {
        printFailure(error);
        process.exitCode = 1;
      }
    });

  program
    .command("inspect <input>")
    .description(
      "Inspect a Majik Signature envelope without modifying the file.",
    )
    .option("--json", "Print the structured inspection result as JSON.")
    .action(async (input: string, options: Record<string, any>) => {
      const normalized: InspectCliOptions = {
        input,
        json: Boolean(options.json),
      };

      try {
        const response = await runInspect(normalized);

        if (normalized.json) {
          printJsonResult(response);
        } else {
          printResult(response);
        }

        process.exitCode = response.ok ? 0 : 1;
      } catch (error) {
        printFailure(error);
        process.exitCode = 1;
      }
    });

  return program;
}

/**
 * Production entrypoint.
 */
export async function main(argv = process.argv): Promise<void> {
  const version = await getPackageVersion();

  const program = createProgram(version);

  await program.parseAsync(argv);
}

/**
 * Only execute automatically when this file itself is invoked.
 *
 * Importing `src/cli.ts` from Vitest therefore does not start Commander.
 */
function isDirectCliExecution(): boolean {
  const argvEntry = process.argv[1];
  if (!argvEntry) return false;

  const moduleEntry = fileURLToPath(import.meta.url);
  try {
    // npm and npx launch package binaries through node_modules/.bin symlinks.
    // Compare their canonical targets so the CLI still runs from those bins.
    return realpathSync(argvEntry) === realpathSync(moduleEntry);
  } catch {
    return resolve(argvEntry) === resolve(moduleEntry);
  }
}

const isDirectExecution = isDirectCliExecution();

if (isDirectExecution) {
  main().catch((error) => {
    printFailure(error);
    process.exitCode = 2;
  });
}
