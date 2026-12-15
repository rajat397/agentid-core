#!/usr/bin/env node
// Assert what a video shows from its perceived timeline.
// Usage: node check.mjs --timeline DIR/timeline.json --expect "ALLOWED,DENIED" [--min-frames 2]
import fs from "node:fs";

const args = process.argv.slice(2);
function flag(name, fallback) {
  const at = args.indexOf(`--${name}`);
  return at >= 0 && at + 1 < args.length ? args[at + 1] : fallback;
}
const timelinePath = flag("timeline");
const expect = (flag("expect", "") || "").split(",").map((item) => item.trim()).filter(Boolean);
const minFrames = Number(flag("min-frames", "1"));
if (!timelinePath) {
  console.error('usage: node check.mjs --timeline FILE --expect "A,B" [--min-frames N]');
  process.exit(2);
}
const timeline = JSON.parse(fs.readFileSync(timelinePath, "utf8"));
const failures = [];

// 1. Presence and order: each expected marker appears, in order. Terminal
// text accumulates within a frame, so ordering also compares the position
// inside the same frame's text.
let searchFrom = 0;
let searchPos = -1;
for (const marker of expect) {
  let found = -1;
  let foundPos = -1;
  for (let index = searchFrom; index < timeline.length && found < 0; index++) {
    const text = timeline[index].text;
    const from = index === searchFrom ? searchPos + 1 : 0;
    const at = text.indexOf(marker, from);
    if (at >= 0) {
      found = index;
      foundPos = at;
    }
  }
  if (found < 0) {
    failures.push(`missing marker ${JSON.stringify(marker)} after t=${timeline[Math.min(searchFrom, timeline.length - 1)]?.t ?? 0}s`);
  } else {
    searchFrom = found;
    searchPos = foundPos;
  }
}

// 2. Persistence: a marker a human could read stays on screen for
// minFrames consecutive sampled frames somewhere.
if (minFrames > 1) {
  for (const marker of expect) {
    let run = 0;
    let best = 0;
    for (const entry of timeline) {
      run = entry.text.includes(marker) ? run + 1 : 0;
      best = Math.max(best, run);
    }
    if (best < minFrames) {
      failures.push(`marker ${JSON.stringify(marker)} visible for ${best} frame(s), need ${minFrames}`);
    }
  }
}

// 3. Motion: it is a video, not a still.
const distinct = new Set(timeline.map((entry) => entry.text));
if (timeline.length > 3 && distinct.size < 3) {
  failures.push(`only ${distinct.size} distinct frame texts - the recording looks static`);
}

if (failures.length > 0) {
  console.error("VIDEO CHECK FAILED:");
  for (const failure of failures) console.error("  - " + failure);
  console.error("\nPerceived timeline:");
  for (const entry of timeline) console.error(`  t=${entry.t}s: ${entry.text.replace(/\n/g, " | ").slice(0, 160)}`);
  process.exit(1);
}
console.log(`VIDEO CHECK PASSED: ${expect.length} marker(s) in order, ${timeline.length} frames perceived`);
