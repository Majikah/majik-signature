import { readFile, writeFile } from "node:fs/promises";

const requested = process.argv[2];
if (!requested || !/^\\d+\\.\\d+\\.\\d+$/.test(requested)) {
  console.error("Usage: npm run release:prepare -- <major.minor.patch>");
  process.exit(1);
}

const packagePath = new URL("../package.json", import.meta.url);
const lockPath = new URL("../package-lock.json", import.meta.url);
const pkg = JSON.parse(await readFile(packagePath, "utf8"));
const lock = JSON.parse(await readFile(lockPath, "utf8"));
const parts = (value) => value.split(".").map(Number);
const [major, minor, patch] = parts(requested);
const [currentMajor, currentMinor, currentPatch] = parts(pkg.version);
const isGreater = major > currentMajor ||
  (major === currentMajor && minor > currentMinor) ||
  (major === currentMajor && minor === currentMinor && patch > currentPatch);

if (!isGreater) {
  console.error(`Target version ${requested} must be greater than current version ${pkg.version}.`);
  process.exit(1);
}

const previous = pkg.version;
pkg.version = requested;
lock.version = requested;
if (lock.packages?.[""]) lock.packages[""].version = requested;
await writeFile(packagePath, `${JSON.stringify(pkg, null, 2)}\\n`);
await writeFile(lockPath, `${JSON.stringify(lock, null, 2)}\\n`);
console.log(`Prepared ${pkg.name} ${previous} -> ${requested}.`);
console.log("No commit, tag, push, or publish action was performed.");
