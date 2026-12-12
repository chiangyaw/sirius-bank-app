// Operator-facing narration for the live run.

const STAGES = {};
let stageCounter = 0;

/** Print a labeled kill-chain line. */
export function report(stage, detail) {
  if (!(stage in STAGES)) STAGES[stage] = ++stageCounter;
  console.log(`\n\x1b[1;31m[KILLCHAIN ${STAGES[stage]}]\x1b[0m \x1b[33m${stage}\x1b[0m — ${detail}`);
}

/** Print a labeled, indented result block. */
export function show(label, output) {
  const text = (output || "").trim();
  const body = !text ? " (no output)" : text.includes("\n") ? "\n   " + text.replace(/\n/g, "\n   ") : " " + text;
  console.log(`   ${label}:${body}`);
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
