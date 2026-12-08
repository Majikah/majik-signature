#!/usr/bin/env node
/**
 * Narrow AST-based security lint for signature, hash, and protocol boundaries.
 * TypeScript's compiler remains the general type-checking gate; this lint
 * prohibits a small set of high-risk constructs in designated trust-boundary
 * modules.
 */
import { readFile } from "node:fs/promises";
import * as tsModule from "typescript";

// TypeScript currently publishes a CommonJS compiler API; Node ESM exposes it
// under `default`, while some module loaders surface the named API directly.
const ts = tsModule.default ?? tsModule;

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
];

const errors = [];

function propertyPath(expression) {
  if (ts.isIdentifier(expression)) return expression.text;
  if (ts.isPropertyAccessExpression(expression)) {
    const prefix = propertyPath(expression.expression);
    return prefix ? `${prefix}.${expression.name.text}` : expression.name.text;
  }
  if (
    ts.isElementAccessExpression(expression) &&
    expression.argumentExpression &&
    ts.isStringLiteral(expression.argumentExpression)
  ) {
    const prefix = propertyPath(expression.expression);
    return prefix
      ? `${prefix}[${expression.argumentExpression.text}]`
      : undefined;
  }
  return undefined;
}

function report(file, source, node, message) {
  const point = source.getLineAndCharacterOfPosition(node.getStart(source));
  errors.push(`${file}:${point.line + 1}:${point.character + 1} ${message}`);
}

for (const file of CRITICAL_FILES) {
  let contents;
  try {
    contents = await readFile(file, "utf8");
  } catch (error) {
    errors.push(`${file}: unable to read security-critical source: ${String(error)}`);
    continue;
  }

  if (/^\s*\/\/\s*@ts-(?:ignore|nocheck|expect-error)\b/m.test(contents)) {
    errors.push(
      `${file}: TypeScript suppression directives are not allowed in security-critical source`,
    );
  }

  const source = ts.createSourceFile(
    file,
    contents,
    ts.ScriptTarget?.Latest ?? 99,
    true,
    ts.ScriptKind?.TS ?? 3,
  );

  function visit(node) {
    if (ts.isCallExpression(node)) {
      const path = propertyPath(node.expression);
      if (path === "eval" || path?.endsWith(".eval")) {
        report(file, source, node, "dynamic eval execution is prohibited");
      }
      if (path === "Math.random") {
        report(file, source, node, "Math.random() is not cryptographically secure");
      }
    }

    if (ts.isNewExpression(node)) {
      const path = propertyPath(node.expression);
      if (path === "Function" || path?.endsWith(".Function")) {
        report(file, source, node, "dynamic Function construction is prohibited");
      }
    }

    if (
      (file.startsWith("src/core/hash/") ||
        file.startsWith("src/core/signature/") ||
        file.startsWith("src/protocol/")) &&
      ts.isAsExpression(node) &&
      node.type.kind === ts.SyntaxKind.AnyKeyword
    ) {
      report(file, source, node, "explicit 'as any' casts are prohibited in protocol/crypto primitives");
    }

    ts.forEachChild(node, visit);
  }

  visit(source);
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
