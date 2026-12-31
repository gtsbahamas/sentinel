import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

// Guards against the lock file drifting back onto ws or vite releases with
// published OSV advisories (Refs gtsbahamas/fleet#21090). Raise a floor when a
// new advisory lands; never lower one.
//   ws   < 8.23.4: GHSA-25qv-j4h4-x525, GHSA-8862-65x6-997w, GHSA-rx28-c24h-x234, GHSA-w7p6-25gg-jppr
//   vite < 6.4.6 : GHSA-p4f5-76q4-ffq7 (no fixed 5.x release) and others
//   @anthropic-ai/sdk < 0.91.1: GHSA-p7fg-763f-g4gf
const FLOORS: Record<string, string> = { ws: "8.23.4", vite: "6.4.6", "@anthropic-ai/sdk": "0.91.1" };

const root = join(__dirname, "..", "..");

function cmp(a: string, b: string): number {
  const pa = a.split("-")[0].split(".").map(Number);
  const pb = b.split("-")[0].split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

describe("dependency security floors", () => {
  it("compares versions numerically, not as strings", () => {
    expect(cmp("8.23.10", "8.23.4")).toBeGreaterThan(0);
    expect(cmp("5.4.21", "6.4.6")).toBeLessThan(0);
    expect(cmp("8.23.4", "8.23.4")).toBe(0);
  });

  it("every floored copy (ws, vite, @anthropic-ai/sdk) in package-lock.json, nested ones included, is at or above its floor", () => {
    const lock = JSON.parse(readFileSync(join(root, "package-lock.json"), "utf8")) as {
      packages: Record<string, { version?: string }>;
    };
    const seen: string[] = [];
    const below: string[] = [];
    for (const [path, meta] of Object.entries(lock.packages)) {
      const name = path.split("node_modules/").pop() ?? "";
      const floor = FLOORS[name];
      if (!floor || !meta.version) continue;
      seen.push(`${path}@${meta.version}`);
      if (cmp(meta.version, floor) < 0) below.push(`${path}@${meta.version} (floor ${floor})`);
    }
    expect(seen.length).toBeGreaterThan(0);
    expect(below).toEqual([]);
  });

  it.each(["ws", "@anthropic-ai/sdk"])("package.json does not allow a %s release below the floor", (name) => {
    const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as {
      dependencies: Record<string, string>;
    };
    const min = pkg.dependencies[name].replace(/^[\^~>=]+/, "");
    expect(cmp(min, FLOORS[name])).toBeGreaterThanOrEqual(0);
  });
});
