import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  AIFindingSchema,
  MAX_MODEL_OUTPUT_BYTES,
  MAX_MODEL_OUTPUT_DEPTH,
  boundedSafeParse,
  modelOutputTooLarge,
} from "../../../src/layers/ai/schema.js";

const valid = {
  ruleId: "AI-IDOR-001",
  domain: "auth-access-control",
  severity: "high",
  confidence: "medium",
  title: "Missing ownership check before user update",
  description: "The PATCH handler updates the row without verifying the caller owns it.",
  evidence: [{ file: "src/app/api/users/[id]/route.ts", line: 42 }],
  remediation: "Confirm session.user.id === params.id before updating the row.",
  reasoning: "params.id flows straight into the .eq() filter with no ownership check.",
};

describe("boundedSafeParse (model output size cap, GHSA-mrhx-c7xc-m3w5)", () => {
  it("parses ordinary model output unchanged", () => {
    const r = boundedSafeParse(AIFindingSchema, valid);
    expect(r.success).toBe(true);
  });

  it("refuses an oversized collection before zod validates it", () => {
    const huge = { ...valid, evidence: Array.from({ length: 200_000 }, () => ({ file: "a.ts", line: 1 })) };
    const r = boundedSafeParse(AIFindingSchema, huge);
    expect(r.success).toBe(false);
    if (!r.success) expect(r.error.message).toContain(`larger than ${MAX_MODEL_OUTPUT_BYTES} bytes`);
  });

  it("refuses one oversized string", () => {
    expect(modelOutputTooLarge({ s: "x".repeat(MAX_MODEL_OUTPUT_BYTES + 1) })).toMatch(/larger than/);
  });

  it("counts UTF-8 bytes, not UTF-16 units", () => {
    const threeByte = "\u20ac".repeat(Math.ceil(MAX_MODEL_OUTPUT_BYTES / 2));
    expect(threeByte.length).toBeLessThan(MAX_MODEL_OUTPUT_BYTES);
    expect(modelOutputTooLarge({ s: threeByte })).toMatch(/larger than/);
  });

  it("refuses over-deep nesting", () => {
    let deep: unknown = "leaf";
    for (let i = 0; i <= MAX_MODEL_OUTPUT_DEPTH + 1; i++) deep = { d: deep };
    expect(modelOutputTooLarge(deep)).toMatch(/nested deeper/);
  });

  it("every model-output parse in src/layers/ai goes through boundedSafeParse", () => {
    const dir = join(__dirname, "../../../src/layers/ai");
    const offenders = readdirSync(dir)
      .filter((f) => f.endsWith(".ts") && f !== "schema.ts")
      .filter((f) => /\.safeParse\(|\.parse\(/.test(readFileSync(join(dir, f), "utf8").replace(/JSON\.parse\(/g, "")));
    expect(offenders).toEqual([]);
  });
});
