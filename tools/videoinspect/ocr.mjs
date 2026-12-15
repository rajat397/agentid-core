#!/usr/bin/env node
// Perceive a video: sample frames, OCR each, write a timestamped timeline.
// Usage: node ocr.mjs --video FILE --fps 2 --out DIR
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createWorker } from "tesseract.js";

const args = process.argv.slice(2);
function flag(name, fallback) {
  const at = args.indexOf(`--${name}`);
  return at >= 0 && at + 1 < args.length ? args[at + 1] : fallback;
}
const video = flag("video");
const fps = flag("fps", "2");
const out = flag("out", "video-inspect");
if (!video) {
  console.error("usage: node ocr.mjs --video FILE [--fps N] [--out DIR]");
  process.exit(2);
}
const framesDir = path.join(out, "frames");
fs.mkdirSync(framesDir, { recursive: true });
execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-i", video, "-vf", `fps=${fps}`, path.join(framesDir, "frame_%04d.png")]);

const worker = await createWorker("eng");
const timeline = [];
const frameNames = fs.readdirSync(framesDir).filter((name) => name.endsWith(".png")).sort();
for (const [index, name] of frameNames.entries()) {
  const { data } = await worker.recognize(path.join(framesDir, name));
  const text = data.text.replace(/\r/g, "").split("\n").map((line) => line.trimEnd()).filter((line) => line.trim() !== "").join("\n");
  timeline.push({ t: Number((index / Number(fps)).toFixed(3)), frame: name, text });
}
await worker.terminate();
fs.writeFileSync(path.join(out, "timeline.json"), JSON.stringify(timeline, null, 2) + "\n");
const transcript = timeline.map((entry) => `--- t=${entry.t}s (${entry.frame})\n${entry.text}`).join("\n");
fs.writeFileSync(path.join(out, "transcript.txt"), transcript + "\n");
console.log(`perceived ${timeline.length} frames -> ${path.join(out, "timeline.json")}`);
