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
import { runTsaRequestV3, runTsaAttachV3 } from "./cli-core/v3.js";

import { printFailure, printJsonResult, printResult } from "./cli-core/output.js";

import { getPackageVersion } from "./cli-core/io.js";

import type {
  CanSignCliOptions,
  InspectCliOptions,
  SealCliOptions,
  SignCliOptions,
  VerifyCliOptions,
  TsaRequestCliOptions,
  TsaAttachCliOptions,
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

function parseNonNegativeInteger(value: string): number {
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new Error("Expected a non-negative safe integer.");
  }
  return parsed;
}

function failUsage(message: string): never {
  console.error(`✘ ${message}`);
  process.exitCode = 2;
  throw new Error(message);
}

function selectedSchemaVersion(options: Record<string, unknown>): 1 | 2 | 3 {
  const v1 = Boolean(options.v1);
  const v2 = Boolean(options.v2);
  const v3 = Boolean(options.v3);
  const selected = Number(v1) + Number(v2) + Number(v3);
  if (selected > 1) {
    failUsage("--v1, --v2, and --v3 are mutually exclusive.");
  }
  return v1 ? 1 : v2 ? 2 : 3;
}

function normalizeSignOptions(
  input: string,
  options: Record<string, any>,
): SignCliOptions {
  const map = Boolean(options.map || options.mjksmap || options.asMap);
  const cosignMap = options.cosign ?? options.cosignMap;
  const schemaVersion = selectedSchemaVersion(options);

  if (schemaVersion === 1 && (options.algorithm?.length || options.hashAlgorithm)) {
    failUsage("--algorithm and --hash-algorithm require V2 or V3.");
  }
  if (schemaVersion === 1 && (options.requiredSigner?.length || options.quorum !== undefined)) {
    failUsage("--required-signer and --quorum require V2 or V3.");
  }
  if (cosignMap && (options.requiredSigner?.length || options.quorum !== undefined)) {
    failUsage("--required-signer and --quorum can only be set when creating a new envelope, not while co-signing an existing map.");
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

  if (options.tsaToken && schemaVersion !== 2 && !(schemaVersion === 1 && cosignMap)) {
    failUsage("--tsa-token is a V2 workflow; select --v2 and --detached.");
  }
  if (options.tsaToken && !options.detached && !(schemaVersion === 1 && cosignMap)) {
    failUsage("--tsa-token requires detached signing; legacy V1 map cosigning may still use it.");
  }

  if (options.allowKey.length > 0 && cosignMap) {
    failUsage("--allow-key cannot be used with --cosign.");
  }
  if (schemaVersion === 3 && (map || cosignMap || options.bundle || options.continueOnError || options.tsaToken)) {
    failUsage("V3 currently supports single-file signing only; select --v2 for MJKSMAP, bundles, batch processing, and TSA workflows.");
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
    schemaVersion,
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
      "Majik Signature CLI — V3 by default for single-file signing, verification, and authenticated seals; V1/V2 remain explicitly selectable.",
    )
    .version(version)
    .showHelpAfterError()
    .showSuggestionAfterError();

  program
    .command("sign <input>")
    .description("Sign one file with V3 by default; use --v2 for V2 workflows or --v1 for legacy V1 output.")
    .requiredOption(
      "-k, --key <path>",
      "Majik Key JSON backup used for signing.",
    )
    .option("-o, --output <path>", "Output file or output directory.")
    .option("--v3", "Explicitly select the default V3 single-file protocol.")
    .option("--v2", "Select V2 for batch, MJKSMAP, TSA, and legacy file workflows.")
    .option("--v1", "Write a legacy V1 signature/envelope.")
    .option("--algorithm <keyId>", "Registered V2/V3 signature key ID; repeat to select multiple. Defaults to Ed25519 + ML-DSA-87.", collectValue, [])
    .option("--hash-algorithm <hashId>", "Registered V2/V3 content-hash ID; defaults to hash:sha-256.")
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
      "Signer fingerprint that must sign; repeat to require multiple identities (V2/V3).",
      collectValue,
      [],
    )
    .option("--quorum <minimumSigners>", "Minimum distinct signer count required by the V2/V3 policy.", parsePositiveInteger)
    .option("--tsa-token <path>", "Pre-issued V2 Majik Timestamp token JSON; select --v2 (one detached file).")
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
    .description("Verify an embedded or detached V3 signature by default; use --v2 for MJKSMAP and V2 workflows or --v1 for legacy V1-only verification.")
    .option("-k, --key <path>", "Optional Majik Key JSON backup used to pin one trusted signer.")
    .option(
      "--trusted-signer <path>",
      "Public-key-only ExpectedSignerV2/ExpectedSignerV3 JSON descriptor; repeat for each trusted signer.",
      collectValue,
      [],
    )
    .option(
      "--require-trusted",
      "Fail unless every signature is verified against a caller-supplied trusted public key (the V3 default).",
    )
    .option(
      "--allow-embedded-signers",
      "Explicitly allow V3 verification using embedded keys for signers without caller trust.",
    )
    .option("--require-sealed", "Fail unless the V3 envelope contains a seal (presence only; not sealer identity).")
    .option("--expected-policy-hash <path>", "Canonical MajikHashJSON file containing the V3 policy hash expected by the caller.")
    .option(
      "--trusted-sealer <path>",
      "Public-key-only ExpectedSignerV3 JSON descriptor for the envelope sealer.",
    )
    .option(
      "--require-trusted-sealer",
      "Fail unless an envelope seal matches the caller-trusted sealer descriptor.",
    )
    .option("--trusted-tsa <path>", "Public-key-only ExpectedSignerV3 descriptor for the timestamp authority.")
    .option("--require-trusted-tsa", "Fail unless every signer has a trusted signature-scope V3 timestamp.")
    .option("--max-timestamp-age-ms <milliseconds>", "Reject V3 timestamp tokens older than this age.", parseNonNegativeInteger)
    .option("--max-timestamp-future-skew-ms <milliseconds>", "Maximum accepted V3 timestamp future skew; defaults to zero.", parseNonNegativeInteger)
    .option(
      "--required-signer <fingerprint>",
      "Additional signer identity that must be present and caller-trusted in V3; repeat for multiple identities.",
      collectValue,
      [],
    )
    .option("--quorum <minimumSigners>", "Additional minimum count of distinct caller-trusted V3 signers (V3).", parsePositiveInteger)
    .option("--detached <path>", "Detached .mjksig envelope to verify against the input file.")
    .option("--map <path>", "MJKSMAP manifest used to verify the input directory.")
    .option(
      "--order <signers>",
      "Comma-separated signer fingerprints.",
      parseCsv,
      [],
    )
    .option("--strict", "Require --order to match the full chronological signer sequence.")
    .option("--v3", "Explicitly select the default V3 single-file verifier.")
    .option("--v2", "Use the V2 verifier, including MJKSMAP support.")
    .option("--v1", "Use the legacy V1-only verifier.")
    .option("--json", "Print the structured verification result as JSON.")
    .action(async (input: string, options: Record<string, any>) => {
      const schemaVersion = selectedSchemaVersion(options);
      if (options.map && options.detached) failUsage("--map and --detached cannot be combined.");
      if (options.strict && !(options.order?.length)) failUsage("--strict requires --order.");
      if (schemaVersion === 3 && (options.map || options.order?.length || options.strict)) {
        failUsage("V3 CLI does not implement MJKSMAP or signing-order verification; select --v2.");
      }
      if ((options.requireSealed || options.expectedPolicyHash || options.trustedSealer || options.requireTrustedSealer) && schemaVersion !== 3) {
        failUsage("--require-sealed, --expected-policy-hash, --trusted-sealer, and --require-trusted-sealer require V3 verification.");
      }
      if ((options.trustedTsa || options.requireTrustedTsa || options.maxTimestampAgeMs !== undefined ||
          options.maxTimestampFutureSkewMs !== undefined) && schemaVersion !== 3) {
        failUsage("--trusted-tsa, --require-trusted-tsa, and V3 timestamp age options require V3 verification.");
      }
      if (options.requireTrustedTsa && !options.trustedTsa) {
        failUsage("--require-trusted-tsa requires --trusted-tsa.");
      }
      if (options.requireTrustedSealer && !options.trustedSealer) {
        failUsage("--require-trusted-sealer requires --trusted-sealer.");
      }
      if (options.v1 && (options.trustedSigner?.length || options.requireTrusted || options.requiredSigner?.length || options.quorum !== undefined)) {
        failUsage("--trusted-signer, --require-trusted, --required-signer, and --quorum require V2 or V3 verification.");
      }
      if (options.requireTrusted && !options.key && !(options.trustedSigner?.length)) {
        failUsage("--require-trusted requires --key or at least one --trusted-signer.");
      }
      const normalized: VerifyCliOptions = {
        schemaVersion,
        input,
        keyPath: options.key,
        trustedSignerPaths: options.trustedSigner ?? [],
        ...(options.trustedSealer ? { trustedSealerPath: options.trustedSealer } : {}),
        ...(options.trustedTsa ? { trustedTsaPath: options.trustedTsa } : {}),
        requireTrusted: Boolean(options.requireTrusted),
        allowEmbeddedSigners: Boolean(options.allowEmbeddedSigners),
        requireSealed: Boolean(options.requireSealed),
        ...(options.expectedPolicyHash ? { expectedPolicyHashPath: options.expectedPolicyHash } : {}),
        requireTrustedSealer: Boolean(options.requireTrustedSealer),
        requireTrustedTimestamps: Boolean(options.requireTrustedTsa),
        ...(options.maxTimestampAgeMs !== undefined ? { maxTimestampAgeMs: options.maxTimestampAgeMs } : {}),
        ...(options.maxTimestampFutureSkewMs !== undefined
          ? { maxTimestampFutureSkewMs: options.maxTimestampFutureSkewMs }
          : {}),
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
    .description("Apply an authenticated V3 seal by default; use --v2 for V2 hash seals or --v1 for legacy V1 seals.")
    .requiredOption(
      "-k, --key <path>",
      "Majik Key JSON backup used to apply the seal.",
    )
    .option("-o, --output <path>", "Optional output path; defaults to updating the input artifact in place.")
    .option("--timestamp <iso>", "Explicit ISO 8601 seal timestamp.")
    .option("--hash-algorithm <hashId>", "V2/V3 seal commitment hash ID; defaults to the protocol-specific SHA-3-512 profile.")
    .option("--v3", "Apply an authenticated V3 participant seal.")
    .option("--v2", "Apply a V2 hash-based integrity seal.")
    .option("--v1", "Seal a legacy V1 envelope.")
    .option("--overwrite", "Allow replacing an existing separate output.")
    .option("--json", "Print the structured seal result as JSON.")
    .action(async (input: string, options: Record<string, any>) => {
      const schemaVersion = selectedSchemaVersion(options);
      if (schemaVersion === 1 && options.hashAlgorithm) failUsage("--hash-algorithm requires V2 or V3.");
      const normalized: SealCliOptions = {
        schemaVersion,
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
    .command("tsa-request <input>")
    .description("Create a requester-bound V3 timestamp request for one signer in an embedded or detached envelope.")
    .option("--detached <path>", "Detached V3 .mjksig sidecar containing the envelope.")
    .option("--signer <fingerprint>", "Signer fingerprint; required when the envelope has multiple signers.")
    .option("--scope <scope>", "Digest scope to timestamp: signature or content.", (value: string) => {
      if (value !== "signature" && value !== "content") {
        throw new Error("V3 timestamp scope must be signature or content.");
      }
      return value;
    }, "signature")
    .requiredOption("-o, --output <path>", "Path for the timestamp request JSON.")
    .option("--overwrite", "Allow replacing an existing request file.")
    .option("--json", "Print the structured request result as JSON.")
    .action(async (input: string, options: Record<string, any>) => {
      const normalized: TsaRequestCliOptions = {
        input,
        ...(options.detached ? { detachedPath: options.detached } : {}),
        ...(options.signer ? { signerId: options.signer } : {}),
        scope: options.scope,
        output: options.output,
        overwrite: Boolean(options.overwrite),
        json: Boolean(options.json),
      };
      try {
        const response = await runTsaRequestV3(normalized);
        if (normalized.json) printJsonResult(response);
        else printResult(response);
        process.exitCode = response.ok ? 0 : 1;
      } catch (error) {
        printFailure(error);
        process.exitCode = 1;
      }
    });

  program
    .command("tsa-attach <input>")
    .description("Attach a V3 TSA token after matching it to the exact saved request.")
    .requiredOption("--token <path>", "V3 timestamp token JSON returned by the TSA.")
    .requiredOption("--request <path>", "Exact request JSON previously created by tsa-request.")
    .requiredOption("--signer <fingerprint>", "Fingerprint of the envelope signer being timestamped.")
    .option("--detached <path>", "Detached V3 .mjksig sidecar to update; otherwise update the embedded file.")
    .option("-o, --output <path>", "Output path; defaults to updating the selected artifact in place.")
    .option("--overwrite", "Allow replacing an existing separate output.")
    .option("--json", "Print the structured attachment result as JSON.")
    .action(async (input: string, options: Record<string, any>) => {
      const normalized: TsaAttachCliOptions = {
        input,
        ...(options.detached ? { detachedPath: options.detached } : {}),
        tokenPath: options.token,
        requestPath: options.request,
        signerId: options.signer,
        output: options.output,
        overwrite: Boolean(options.overwrite),
        json: Boolean(options.json),
      };
      try {
        const response = await runTsaAttachV3(normalized);
        if (normalized.json) printJsonResult(response);
        else printResult(response);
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
