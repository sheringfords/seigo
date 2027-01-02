#!/usr/bin/env node
// CLI runner for the External-Effect Fault Lab (#21).
// Usage: node tools/fault-lab/run.mjs [--json]
import { server } from "../../packages/once/test/pg.mjs";
import { startLedger } from "./ledger.mjs";
import { SCENARIOS, TARGETS, runTrial } from "./scenarios.mjs";

const asJson = process.argv.includes("--json");

const pg = await server();
const ledger = await startLedger();

try {
  const results = [];
  for (const target of TARGETS) {
    for (const scenario of SCENARIOS) {
      results.push(await runTrial({ target, scenario, dsn: pg.dsn, ledger }));
    }
  }

  const report = {
    version: "fault-lab.v1",
    generatedAt: new Date().toISOString(),
    nodeVersion: process.version,
    platform: `${process.platform}/${process.arch}`,
    targets: TARGETS,
    scenarios: SCENARIOS,
    results,
  };

  if (asJson) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    console.log(`External-Effect Fault Lab (${report.nodeVersion}, ${report.platform})\n`);
    console.log("| Target | Scenario | External Writes | Outcome | Detail |");
    console.log("| :--- | :--- | ---: | :--- | :--- |");
    for (const r of results) {
      console.log(`| \`${r.target}\` | \`${r.scenario}\` | ${r.externalWrites} | **${r.outcome}** | ${r.reason} |`);
    }
  }
} finally {
  await ledger.close();
  pg.stop();
}
