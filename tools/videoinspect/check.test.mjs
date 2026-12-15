import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const check = path.join(path.dirname(new URL(import.meta.url).pathname), "check.mjs");

function runCheck(timeline, extra = []) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vi-check-"));
  const file = path.join(dir, "timeline.json");
  fs.writeFileSync(file, JSON.stringify(timeline));
  try {
    execFileSync(process.execPath, [check, "--timeline", file, ...extra], { stdio: "pipe" });
    return { ok: true, output: "" };
  } catch (error) {
    return { ok: false, output: String(error.stdout) + String(error.stderr) };
  }
}

const timeline = [
  { t: 0, frame: "f1", text: "agentid live workflow" },
  { t: 1, frame: "f2", text: "agentid live workflow\nALLOWED receipt rcp_a" },
  { t: 2, frame: "f3", text: "agentid live workflow\nALLOWED receipt rcp_a\nDENIED receipt rcp_b" },
];

test("passes when markers appear in order", () => {
  assert.equal(runCheck(timeline, ["--expect", "agentid,ALLOWED,DENIED"]).ok, true);
});

test("fails on a missing marker", () => {
  const result = runCheck(timeline, ["--expect", "agentid,NEVER"]);
  assert.equal(result.ok, false);
  assert.match(result.output, /missing marker/);
});

test("fails on order violation", () => {
  const result = runCheck(timeline, ["--expect", "DENIED,ALLOWED"]);
  assert.equal(result.ok, false);
});

test("fails a static recording", () => {
  const still = [1, 2, 3, 4, 5].map((i) => ({ t: i, frame: `f${i}`, text: "same screen" }));
  const result = runCheck(still, ["--expect", "same"]);
  assert.equal(result.ok, false);
  assert.match(result.output, /looks static/);
});

test("fails when a marker is not readable long enough", () => {
  const result = runCheck(timeline, ["--expect", "DENIED", "--min-frames", "3"]);
  assert.equal(result.ok, false);
  assert.match(result.output, /visible for 1 frame/);
});
