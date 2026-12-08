import { readFile } from "fs/promises";
import { existsSync } from "fs";
import { resolve } from "path";
import { loadConfig } from "../config.js";
import { runRecon } from "../layers/recon/index.js";
import { runRulesWithIgnored } from "../layers/rules/index.js";
import { registerAllRules } from "./register-rules.js";
import { splitIgnoredFindings, describeIgnoredFinding } from "../utils/ignored-findings.js";
import { inferContext, readContext } from "../layers/context/index.js";
import { splitContextSuppressions } from "../layers/context/suppression.js";
import { registerFixer, resetFixerRegistry } from "../layers/fix/registry.js";
import { crypto001Fixer } from "../layers/fix/deterministic/crypto-001.js";
import { crypto002Fixer } from "../layers/fix/deterministic/crypto-002.js";
import { log005Fixer } from "../layers/fix/deterministic/log-005.js";
import { infra001Fixer } from "../layers/fix/deterministic/infra-001.js";
import { infra006Fixer } from "../layers/fix/deterministic/infra-006.js";
import { getPromptTemplate } from "../layers/fix/ai/prompts.js";
import { runFix } from "../layers/fix/index.js";
import type { Finding, AIConfig } from "../model/types.js";
import type { FixAttempt } from "../layers/fix/types.js";
import { ScanEventEmitter, toFindingEventData } from "../dashboard/events.js";
import type { ConvergeRoundSummary, ConvergeSummary } from "../dashboard/events.js";

export interface FixCommandOptions {
  path: string;
  from?: string;
  rule?: string[];
  dryRun?: boolean;
  noAI?: boolean;
  aiProvider?: "anthropic" | "openai" | "ollama" | "mock";
  aiModel?: string;
  aiMaxCost?: number;
  aiConcurrency?: number;
  converge?: boolean;
  maxRounds?: number;
  dashboard?: boolean;
  dashboardPort?: number;
  /** Bind address for the dashboard; default 127.0.0.1. "0.0.0.0" opts in to LAN access. */
  dashboardHost?: string;
  emitter?: ScanEventEmitter;
}

const AI_RULE_IDS = ["INPUT-005", "AUTH-001", "API-004"];

function registerAllFixers(): void {
  resetFixerRegistry();

  // Deterministic fixers
  registerFixer(crypto001Fixer);
  registerFixer(crypto002Fixer);
  registerFixer(log005Fixer);
  registerFixer(infra001Fixer);
  registerFixer(infra006Fixer);

  // AI fixers — registered as type "ai" with aiPromptId pointing to prompt templates
  for (const ruleId of AI_RULE_IDS) {
    const template = getPromptTemplate(ruleId);
    if (template) {
      registerFixer({
        ruleId,
        type: "ai",
        aiPromptId: ruleId,
      });
    }
  }
}

// `ignored`: findings the config's `ignore` covers; never offered for fixing.
async function acquireFindings(
  options: FixCommandOptions,
  emitter?: ScanEventEmitter,
): Promise<{ findings: Finding[]; ignored: Finding[] }> {
  if (options.from) {
    // Load findings from a JSON report file
    const reportPath = resolve(options.from);
    if (!existsSync(reportPath)) {
      throw new Error(`Report file not found: ${reportPath}`);
    }
    const raw = await readFile(reportPath, "utf-8");
    const parsed = JSON.parse(raw) as { findings?: Finding[]; ignored?: Finding[] };
    if (!Array.isArray(parsed.findings)) {
      throw new Error(`Report file does not contain a 'findings' array: ${reportPath}`);
    }

    // Emit synthetic recon events from findings so the dashboard graph populates
    if (emitter) {
      const seenFiles = new Set<string>();
      for (const f of parsed.findings) {
        const file = f.evidence?.[0]?.file;
        if (!file || seenFiles.has(file)) continue;
        seenFiles.add(file);

        // Classify as API route vs frontend route based on file path
        const isApi = /\/(api|routes?|server|middleware|edge-functions?|functions?)\//.test(file)
          || /route\.(ts|js)$/.test(file);

        if (isApi) {
          emitter.emitEvent({
            type: "recon:endpoint",
            data: { path: file, method: "GET", file, hasValidation: false, hasAuthCheck: false, usesServiceRole: false },
          });
        } else {
          emitter.emitEvent({
            type: "recon:route",
            data: { path: file, method: "GET", file, isApi: false, hasAuthCheck: false },
          });
        }
      }
    }

    return { findings: parsed.findings, ignored: Array.isArray(parsed.ignored) ? parsed.ignored : [] };
  }

  // Run a fresh scan to get findings (with context suppression, matching scan command)
  const config = await loadConfig(options.path);

  emitter?.emitEvent({ type: "layer:start", layer: "recon", timestamp: Date.now() });
  const reconStart = Date.now();
  const model = await runRecon(options.path, config.exclude, emitter ?? undefined);
  emitter?.emitEvent({ type: "layer:complete", layer: "recon", durationMs: Date.now() - reconStart, timestamp: Date.now() });

  const contextFromFile = await readContext(options.path);
  const context = contextFromFile ?? await inferContext(model);

  registerAllRules();

  emitter?.emitEvent({ type: "layer:start", layer: "rules", timestamp: Date.now() });
  const rulesStart = Date.now();
  const { findings: activeRuleFindings, ignored: ignoredByComment } = await runRulesWithIgnored(
    model,
    context,
    emitter ?? undefined,
  );
  if (ignoredByComment.length > 0) {
    process.stderr.write(
      `${ignoredByComment.length} finding(s) are ignored by sentinel:ignore comments and will not be fixed: ${ignoredByComment
        .map((i) => `${i.ruleId} (${i.file}:${i.line})`)
        .join(", ")}\n`,
    );
  }
  const { kept: rawFindings, ignored } = splitIgnoredFindings(activeRuleFindings, options.path, config.ignore);
  emitter?.emitEvent({ type: "layer:complete", layer: "rules", durationMs: Date.now() - rulesStart, timestamp: Date.now() });

  if (ignored.length > 0) {
    // stderr: stdout carries the fix results.
    process.stderr.write(`Ignored by .sentinelrc.json (${ignored.length}), not offered for fixing:\n`);
    for (const f of ignored) process.stderr.write(`  ${describeIgnoredFinding(f)}\n`);
  }

  const { findings, suppressed } = splitContextSuppressions(rawFindings, context);
  if (suppressed.length > 0) {
    process.stderr.write(
      `${suppressed.length} finding(s) are suppressed by project context and will not be fixed (sentinel scan --no-dismiss lists them).\n`,
    );
  }

  // Emit suppressed findings to dashboard (runRules doesn't emit them)
  if (emitter) {
    for (const f of findings) {
      emitter.emitEvent({
        type: "finding",
        data: {
          id: f.id,
          ruleId: f.ruleId,
          severity: f.severity,
          title: f.title,
          description: f.description,
          impact: f.impact,
          file: f.evidence[0]?.file ?? "unknown",
          line: f.evidence[0]?.line,
          domain: f.domain,
          layer: f.layer,
          remediation: f.remediation,
        },
      });
    }
  }

  return { findings, ignored };
}

function buildAIConfig(options: FixCommandOptions, baseProvider: "anthropic" | "openai" | "ollama" | "mock"): AIConfig {
  const provider = options.aiProvider ?? baseProvider;
  const PROVIDER_DEFAULT_MODELS: Record<string, string> = {
    anthropic: "claude-sonnet-4-6",
    openai: "gpt-5",
    ollama: "llama3.1:8b",
    mock: "mock",
  };
  return {
    enabled: true,
    provider,
    model: options.aiModel ?? PROVIDER_DEFAULT_MODELS[provider] ?? "claude-sonnet-4-6",
    deep: false,
    maxCostUsd: options.aiMaxCost ?? 2.0,
    maxTokensPerEndpoint: 8000,
    concurrency: options.aiConcurrency ?? 3,
    dryRun: options.dryRun ?? false,
    magicLinkRoutes: [],
  };
}

function formatFixResults(attempts: FixAttempt[], filesModified: string[], dryRun: boolean): string {
  const fixed = attempts.filter((a) => a.status === "fixed");
  const skipped = attempts.filter((a) => a.status === "skipped");
  const failed = attempts.filter((a) => a.status === "failed");

  const lines: string[] = [];
  lines.push("");
  lines.push("Fix Results");
  lines.push("───────────");

  if (dryRun) {
    lines.push("Mode: dry-run (no files written)");
    lines.push("");
  }

  if (fixed.length > 0) {
    lines.push(`✓ Fixed (${fixed.length}):`);
    for (const a of fixed) {
      lines.push(`  ${a.ruleId}  ${a.file}${a.description ? `  — ${a.description}` : ""}`);
    }
    lines.push("");
  }

  if (failed.length > 0) {
    lines.push(`✗ Failed (${failed.length}):`);
    for (const a of failed) {
      lines.push(`  ${a.ruleId}  ${a.file}${a.reason ? `  — ${a.reason}` : ""}`);
    }
    lines.push("");
  }

  if (skipped.length > 0) {
    lines.push(`⊘ Skipped (${skipped.length}):`);
    for (const a of skipped) {
      lines.push(`  ${a.ruleId}  ${a.file}${a.reason ? `  — ${a.reason}` : ""}`);
    }
    lines.push("");
  }

  lines.push(`Summary: ${fixed.length} fixed, ${failed.length} failed, ${skipped.length} skipped`);

  if (!dryRun && filesModified.length > 0) {
    lines.push("");
    lines.push(`Files modified (${filesModified.length}):`);
    for (const f of filesModified) {
      lines.push(`  ${f}`);
    }
  }

  lines.push("");
  return lines.join("\n");
}

async function runSingleRound(options: FixCommandOptions, emitter?: ScanEventEmitter, round?: number): Promise<{
  totalFindings: number;
  fixedCount: number;
  failedCount: number;
  skippedCount: number;
  filesModified: string[];
  attempts: FixAttempt[];
}> {
  const config = await loadConfig(options.path);

  registerAllFixers();

  // Emit scan:start so the dashboard builds its graph structure
  emitter?.emitEvent({ type: "scan:start", project: options.path, timestamp: Date.now() });

  let findings: Finding[];
  let ignored: Finding[];
  try {
    // Pass emitter so recon events (routes, endpoints, data models) and
    // finding events flow to the dashboard, building the lane graph
    ({ findings, ignored } = await acquireFindings(options, emitter));
  } catch (err) {
    process.stderr.write(`Error acquiring findings: ${err instanceof Error ? err.message : String(err)}\n`);
    return { totalFindings: 0, fixedCount: 0, failedCount: 0, skippedCount: 0, filesModified: [], attempts: [] };
  }

  // Emit scan:complete so the dashboard adopts orphaned findings and builds the graph
  if (emitter) {
    const sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<string, number>;
    for (const f of findings) {
      if (sevCounts[f.severity] !== undefined) sevCounts[f.severity]++;
    }
    emitter.emitEvent({
      type: "scan:complete",
      summary: {
        routes: 0,
        endpoints: 0,
        dataModels: 0,
        externalServices: 0,
        findings: sevCounts as any,
        ignored: ignored.map(toFindingEventData),
        durationMs: 0,
      },
      timestamp: Date.now(),
    });
  }

  if (findings.length === 0) {
    return { totalFindings: 0, fixedCount: 0, failedCount: 0, skippedCount: 0, filesModified: [], attempts: [] };
  }

  const aiConfig = buildAIConfig(options, config.ai.provider);

  const result = await runFix({
    findings,
    ruleFilter: options.rule && options.rule.length > 0 ? options.rule : undefined,
    noAI: options.noAI ?? false,
    dryRun: options.dryRun ?? false,
    aiConfig,
    emitter,
    round,
  });

  const fixedCount = result.attempts.filter((a) => a.status === "fixed").length;
  const failedCount = result.attempts.filter((a) => a.status === "failed").length;
  const skippedCount = result.attempts.filter((a) => a.status === "skipped").length;

  return {
    totalFindings: findings.length,
    fixedCount,
    failedCount,
    skippedCount,
    filesModified: result.filesModified,
    attempts: result.attempts,
  };
}

export async function runFixCommand(options: FixCommandOptions): Promise<number> {
  const emitter = options.emitter ?? (options.dashboard ? new ScanEventEmitter() : null);

  // Start dashboard server if requested
  let dashboardHandle: import("../dashboard/server.js").DashboardHandle | null = null;
  if (options.dashboard && emitter) {
    const { startDashboard } = await import("../dashboard/server.js");
    dashboardHandle = await startDashboard(emitter, { port: options.dashboardPort, host: options.dashboardHost, openBrowser: true });
    process.stderr.write(`Dashboard: ${dashboardHandle.url}\n`);
  }

  let exitCode: number;

  if (options.converge && !options.dryRun) {
    exitCode = await runConvergeLoop(options, emitter ?? undefined);
  } else {
    const config = await loadConfig(options.path);

    registerAllFixers();

    let findings: Finding[];
    try {
      ({ findings } = await acquireFindings(options, emitter ?? undefined));
    } catch (err) {
      process.stderr.write(`Error acquiring findings: ${err instanceof Error ? err.message : String(err)}\n`);
      exitCode = 1;
      if (dashboardHandle) await dashboardHandle.close();
      return exitCode;
    }

    if (findings.length === 0) {
      process.stdout.write("No findings to fix.\n");
      exitCode = 0;
      if (dashboardHandle) await dashboardHandle.close();
      return exitCode;
    }

    const aiConfig = buildAIConfig(options, config.ai.provider);

    const result = await runFix({
      findings,
      ruleFilter: options.rule && options.rule.length > 0 ? options.rule : undefined,
      noAI: options.noAI ?? false,
      dryRun: options.dryRun ?? false,
      aiConfig,
      emitter: emitter ?? undefined,
      round: 1,
    });

    process.stdout.write(formatFixResults(result.attempts, result.filesModified, options.dryRun ?? false));
    exitCode = 0;
  }

  // Keep process alive if dashboard is running
  if (dashboardHandle) {
    process.stderr.write(`\nDashboard running at http://localhost:${dashboardHandle.port}\nPress Ctrl+C to exit.\n`);
    process.on("SIGINT", async () => {
      await dashboardHandle!.close();
      process.exit(0);
    });
    await new Promise(() => {}); // Block forever
  }

  return exitCode;
}

async function runConvergeLoop(options: FixCommandOptions, emitter?: ScanEventEmitter): Promise<number> {
  const maxRounds = options.maxRounds ?? 5;
  const roundSummaries: ConvergeRoundSummary[] = [];

  let totalFixed = 0;
  const totalFilesModified = new Set<string>();
  let previousFindingCount = Infinity;
  let stopReason: ConvergeSummary["stopReason"] = "max-rounds";

  emitter?.emitEvent({ type: "converge:start", maxRounds, timestamp: Date.now() });

  process.stdout.write("\n╔══════════════════════════════════════╗\n");
  process.stdout.write("║   sentinel fix --converge            ║\n");
  process.stdout.write("╚══════════════════════════════════════╝\n\n");

  for (let round = 1; round <= maxRounds; round++) {
    process.stdout.write(`── Round ${round}/${maxRounds} ──────────────────────────\n`);

    emitter?.emitEvent({ type: "converge:round:start", round, maxRounds, timestamp: Date.now() });

    // Each round does a fresh scan (no --from) to pick up the current state
    const roundOptions: FixCommandOptions = {
      ...options,
      from: round === 1 ? options.from : undefined, // Only use --from for round 1
      converge: false, // Prevent recursion
    };

    const result = await runSingleRound(roundOptions, emitter, round);

    const findingsAfter = result.totalFindings - result.fixedCount;
    const roundSummary: ConvergeRoundSummary = {
      round,
      findingsBefore: result.totalFindings,
      fixed: result.fixedCount,
      failed: result.failedCount,
      skipped: result.skippedCount,
      findingsAfter,
      filesModified: result.filesModified,
    };
    roundSummaries.push(roundSummary);

    totalFixed += result.fixedCount;
    for (const f of result.filesModified) totalFilesModified.add(f);

    emitter?.emitEvent({
      type: "converge:round:complete",
      round,
      maxRounds,
      summary: roundSummary,
      timestamp: Date.now(),
    });

    process.stdout.write(`  Findings:  ${result.totalFindings}\n`);
    process.stdout.write(`  Fixed:     ${result.fixedCount}\n`);
    process.stdout.write(`  Remaining: ${findingsAfter}\n\n`);

    // Convergence check: stop if no fixes were applied this round
    if (result.fixedCount === 0) {
      if (result.totalFindings === 0) {
        process.stdout.write("✓ Clean — zero findings.\n\n");
        stopReason = "zero-findings";
      } else {
        process.stdout.write(`⊘ Converged — ${result.totalFindings} findings remain but none are auto-fixable.\n\n`);
        stopReason = "no-fixes";
      }
      break;
    }

    // Safety: stop if finding count isn't decreasing (infinite loop protection)
    if (result.totalFindings >= previousFindingCount) {
      process.stdout.write(`⚠ Finding count not decreasing (${previousFindingCount} → ${result.totalFindings}). Stopping.\n\n`);
      stopReason = "not-decreasing";
      break;
    }

    previousFindingCount = result.totalFindings;

    if (round === maxRounds) {
      process.stdout.write(`⚠ Max rounds (${maxRounds}) reached.\n\n`);
      stopReason = "max-rounds";
    }
  }

  // Final summary
  const firstRound = roundSummaries[0];
  const lastRound = roundSummaries[roundSummaries.length - 1];
  const remaining = lastRound ? lastRound.findingsAfter : 0;

  const convergeSummary: ConvergeSummary = {
    rounds: roundSummaries,
    totalFixed,
    initialFindings: firstRound?.findingsBefore ?? 0,
    remainingFindings: remaining,
    totalFilesModified: totalFilesModified.size,
    stopReason,
  };

  emitter?.emitEvent({ type: "converge:complete", summary: convergeSummary, timestamp: Date.now() });

  process.stdout.write("══════════════════════════════════════\n");
  process.stdout.write("  Convergence Summary\n");
  process.stdout.write("══════════════════════════════════════\n\n");

  process.stdout.write(`  Rounds:          ${roundSummaries.length}\n`);
  process.stdout.write(`  Initial:         ${firstRound?.findingsBefore ?? 0} findings\n`);
  process.stdout.write(`  Total fixed:     ${totalFixed}\n`);
  process.stdout.write(`  Remaining:       ${remaining}\n`);
  process.stdout.write(`  Files modified:  ${totalFilesModified.size}\n`);

  if (firstRound && firstRound.findingsBefore > 0) {
    const pct = ((totalFixed / firstRound.findingsBefore) * 100).toFixed(1);
    process.stdout.write(`  Reduction:       ${pct}%\n`);
  }

  process.stdout.write("\n  Round-by-round:\n");
  for (const s of roundSummaries) {
    process.stdout.write(`    ${s.round}. ${s.findingsBefore} findings → ${s.fixed} fixed, ${s.failed} failed, ${s.skipped} skipped\n`);
  }
  process.stdout.write("\n");

  return remaining > 0 ? 1 : 0;
}
