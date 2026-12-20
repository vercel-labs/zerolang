/**
 * Thin JSON stdin/stdout bridge for Python `zerolang.load(...)` so TypeScript and Python
 * share one identical loader, label resolver, contract validator, and guard-page executor.
 */
import { readFileSync } from "node:fs";
import { load, type LoadOptions } from "./index.ts";

type BridgeRequest = {
  hexPath: string;
  options?: LoadOptions;
  inputHex?: string;
  trackAccesses?: boolean;
  maxSteps?: number;
  timeoutMs?: number;
};

const raw = readFileSync(0, "utf8");
const req = JSON.parse(raw) as BridgeRequest;
const routine = load(req.hexPath, req.options ?? {});
const inputBuf = req.inputHex !== undefined ? Buffer.from(req.inputHex, "hex") : Buffer.alloc(0);
const res = routine({
  input: inputBuf,
  trackAccesses: req.trackAccesses,
  maxSteps: req.maxSteps,
  timeoutMs: req.timeoutMs,
});
process.stdout.write(JSON.stringify(res) + "\n");
