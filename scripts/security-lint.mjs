#!/usr/bin/env node
/**
 * Dependency-free source guard for signature, hash, and protocol boundaries.
 *
 * This intentionally checks a narrow set of high-risk constructs. It is not a
 * general JavaScript parser or a substitute for TypeScript's type checker.
 */
import { readFile } from "node:fs/promises";

const CRITICAL_FILES = [
  "src/majik-signature.ts",
  "src/core/security/untrusted-input.ts",
  "src/core/hash/majik-hash.ts",
  "src/core/hash/registry.ts",
  "src/core/hash/validator.ts",
  "src/core/signature/algorithms.ts",
  "src/core/signature/handler.ts",
  "src/core/signature/validator.ts",
  "src/core/validator.ts",
  "src/protocol/v1/signature.ts",
  "src/protocol/v2/signature.ts",
  "src/protocol/v2/envelope.ts",
  "src/protocol/v2/batch.ts",
  "src/core/cbor/deterministic.ts",
  "src/core/payload-v3.ts",
  "src/protocol/v3/signature.ts",
  "src/protocol/v3/envelope.ts",
  "src/protocol/v3/handler.ts",
  "src/protocol/v3/migration.ts",
  "src/protocol/v3/embed.ts",
];

const errors = [];

function maskQuotedStrings(source) {
  const output = source.split("");
  let quote = null;

  for (let index = 0; index < source.length; index++) {
    const char = source[index];

    if (quote !== null) {
      if (char !== "\n" && char !== "\r") output[index] = " ";
      if (char === "\\") {
        if (index + 1 < source.length) {
          index++;
          if (source[index] !== "\n" && source[index] !== "\r") {
            output[index] = " ";
          }
        }
      } else if (char === quote) {
        quote = null;
      }
      continue;
    }

    if (char === "'" || char === '"') {
      quote = char;
      output[index] = " ";
    }
  }

  return output.join("");
}

function maskComments(source) {
  const output = source.split("");
  let index = 0;

  while (index < source.length) {
    if (source[index] === "/" && source[index + 1] === "/") {
      while (index < source.length && source[index] !== "\n") {
        output[index] = " ";
        index++;
      }
      continue;
    }

    if (source[index] === "/" && source[index + 1] === "*") {
      output[index++] = " ";
      output[index++] = " ";
      while (index < source.length) {
        if (source[index] === "*" && source[index + 1] === "/") {
          output[index++] = " ";
          output[index++] = " ";
          break;
        }
        if (source[index] !== "\n" && source[index] !== "\r") {
          output[index] = " ";
        }
        index++;
      }
      continue;
    }

    index++;
  }

  return output.join("");
}

function report(file, source, matchIndex, message) {
  const prefix = source.slice(0, matchIndex);
  const line = prefix.split("\n").length;
  const column = matchIndex - (prefix.lastIndexOf("\n") + 1) + 1;
  errors.push(`${file}:${line}:${column} ${message}`);
}

for (const file of CRITICAL_FILES) {
  let source;
  try {
    source = await readFile(file, "utf8");
  } catch (error) {
    errors.push(`${file}: unable to read security-critical source: ${String(error)}`);
    continue;
  }

  if (/^\s*\/\/\s*@ts-(?:ignore|nocheck|expect-error)\b/m.test(source)) {
    errors.push(
      `${file}: TypeScript suppression directives are not allowed in security-critical source`,
    );
  }

  const code = maskComments(maskQuotedStrings(source));
  const checks = [
    {
      pattern: /\b(?:[\w$]+\s*\.\s*)*eval\s*\(/g,
      message: "dynamic eval execution is prohibited",
    },
    {
      pattern: /\bMath\s*\.\s*random\s*\(/g,
      message: "Math.random() is not cryptographically secure",
    },
    {
      pattern: /\bnew\s+(?:[\w$]+\s*\.\s*)*Function\s*\(/g,
      message: "dynamic Function construction is prohibited",
    },
  ];

  if (
    file.startsWith("src/core/hash/") ||
    file.startsWith("src/core/signature/") ||
    file.startsWith("src/protocol/")
  ) {
    checks.push({
      pattern: /\bas\s+any\b/g,
      message: "explicit 'as any' casts are prohibited in protocol/crypto primitives",
    });
  }

  for (const check of checks) {
    for (const match of code.matchAll(check.pattern)) {
      report(file, code, match.index ?? 0, check.message);
    }
  }
}

if (errors.length > 0) {
  process.stderr.write(
    "Security lint failed:\n" +
      errors.map((error) => `  - ${error}`).join("\n") +
      "\n",
  );
  process.exitCode = 1;
} else {
  process.stdout.write(
    `Security lint passed (${CRITICAL_FILES.length} critical modules checked).\n`,
  );
}
