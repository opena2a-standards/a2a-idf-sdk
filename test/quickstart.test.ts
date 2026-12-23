import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const readme = readFileSync(join(root, "README.md"), "utf-8");

// The first code block of the Quick start section, exactly as a reader copies it.
const quickStart = /\n## Quick start\n(?:(?!\n## )[\s\S])*?\n```(?:js|ts)\n([\s\S]*?)\n```/.exec(
  readme,
)?.[1];

describe("README — quick start", () => {
  let consumer: string;

  // A directory outside the repository holding only the package, as built
  // from this source, and its runtime dependencies.
  beforeAll(() => {
    consumer = mkdtempSync(join(tmpdir(), "a2a-idf-consumer-"));
    const modules = join(consumer, "node_modules");
    const installed = join(modules, "@opena2a", "a2a-idf");
    execFileSync(process.execPath, [
      join(root, "node_modules", "typescript", "bin", "tsc"),
      "-p",
      join(root, "tsconfig.json"),
      "--outDir",
      join(installed, "dist"),
    ]);
    cpSync(join(root, "package.json"), join(installed, "package.json"));
    for (const dep of ["ed25519", "hashes"]) {
      cpSync(join(root, "node_modules", "@noble", dep), join(modules, "@noble", dep), {
        recursive: true,
      });
    }
  }, 60_000);

  afterAll(() => {
    rmSync(consumer, { recursive: true, force: true });
  });

  it("runs unmodified, verifies the request and rejects the repeat", () => {
    expect(quickStart).toBeDefined();
    writeFileSync(join(consumer, "quickstart.mjs"), quickStart!);

    const output = execFileSync(process.execPath, ["quickstart.mjs"], {
      cwd: consumer,
      encoding: "utf-8",
    });

    expect(output).toBe("first delivery: verified\nsecond delivery: replay-detected\n");
  });
});
