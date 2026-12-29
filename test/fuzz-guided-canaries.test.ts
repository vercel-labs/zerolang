import assert from "node:assert/strict";
import { test } from "node:test";

import {
  buildCanaryFramedScratch,
  checkScratchCanaries,
  runGuidedFuzz,
} from "../src/fuzz/guided.ts";

test("scratch canaries pass on intact buffers and catch 1-byte underflow, overflow, and NUL clobber fail-closed", () => {
  const frame = buildCanaryFramedScratch(32, 42, 0, 16);
  assert.equal(frame.buffer.length, 64);
  assert.equal(checkScratchCanaries(frame), null);

  frame.buffer.fill(0x55, frame.payloadOffset, frame.payloadOffset + frame.payloadLength);
  assert.equal(checkScratchCanaries(frame), null);

  const overflowFrame = buildCanaryFramedScratch(32, 42, 1, 16);
  overflowFrame.buffer[overflowFrame.payloadOffset + overflowFrame.payloadLength] = 0x00;
  const ov = checkScratchCanaries(overflowFrame);
  assert.notEqual(ov, null);
  assert.equal(ov!.side, "overflow");
  assert.equal(ov!.byteOffset, 0);
  assert.equal(ov!.actualByte, 0x00);

  const underflowFrame = buildCanaryFramedScratch(32, 42, 2, 16);
  const idx = underflowFrame.payloadOffset - 1;
  underflowFrame.buffer[idx] = (underflowFrame.buffer[idx]! ^ 0x01) & 0xff;
  const uv = checkScratchCanaries(underflowFrame);
  assert.notEqual(uv, null);
  assert.equal(uv!.side, "underflow");
  assert.equal(uv!.byteOffset, 15);
});

test("runGuidedFuzz uses edge feedback to climb multi-stage branches, catch hidden crashes, and detect silent scratch canary overflows", () => {
  const clean = runGuidedFuzz({
    seed: 1337,
    iterations: 6000,
    maxInput: 8,
    initialSeeds: [[0x00, 0x00, 0x00]],
    execute: (input, scratch) => {
      const edges: string[] = ["entry"];
      if (input.length >= 1 && input[0] === 0x5a) {
        edges.push("b0:Z");
        if (input.length >= 2 && input[1] === 0x4c) {
          edges.push("b1:L");
          if (input.length >= 3 && input[2] === 0x21) {
            edges.push("b2:!");
          }
        }
      }
      if (scratch.payloadLength > 0 && input.length > 0) {
        scratch.buffer[scratch.payloadOffset] = input[0]!;
      }
      return { crashed: false, coverageEdges: edges };
    },
  });
  assert.equal(clean.ok, true);
  assert.equal(clean.uniqueEdges, 4, `expected 4 edges, got ${String(clean.uniqueEdges)}`);
  assert.ok(clean.corpusSize >= 4);

  const crashRep = runGuidedFuzz({
    seed: 2026,
    iterations: 8000,
    maxInput: 8,
    initialSeeds: [[0x41, 0x00, 0x00]],
    stopOnFirstFinding: true,
    execute: (input) => {
      const edges: string[] = ["entry"];
      if (input.length >= 1 && input[0] === 0x41) {
        edges.push("s0");
        if (input.length >= 2 && input[1] === 0x42) {
          edges.push("s1");
          if (input.length >= 3 && input[2] === 0x43) {
            edges.push("s2:crash");
            return { crashed: true, crashSignature: "SIGSEGV@0x14", coverageEdges: edges };
          }
        }
      }
      return { crashed: false, coverageEdges: edges };
    },
  });
  assert.equal(crashRep.ok, false);
  assert.equal(crashRep.code, "findings-detected");
  assert.equal(crashRep.findings.length, 1);
  assert.equal(crashRep.findings[0]!.kind, "crash");
  assert.equal(crashRep.findings[0]!.signature, "SIGSEGV@0x14");

  const canaryRep = runGuidedFuzz({
    seed: 99,
    iterations: 2000,
    maxInput: 8,
    scratchPayloadBytes: 16,
    initialSeeds: [[0x01]],
    stopOnFirstFinding: true,
    execute: (input, scratch) => {
      const edges: string[] = ["entry"];
      if (input.length >= 1 && input[0] === 0x7f) {
        edges.push("trigger-overflow");
        scratch.buffer[scratch.payloadOffset + scratch.payloadLength] = 0x42;
      }
      return { crashed: false, coverageEdges: edges };
    },
  });
  assert.equal(canaryRep.ok, false);
  assert.equal(canaryRep.canaryViolationCount, 1);
  assert.equal(canaryRep.findings[0]!.kind, "canary_overflow");

  const badOpts = runGuidedFuzz({
    seed: 1,
    iterations: 0,
    maxInput: 8,
    execute: () => ({ crashed: false, coverageEdges: [] }),
  });
  assert.equal(badOpts.ok, false);
  assert.equal(badOpts.code, "invalid-options");

  // 5. Tight maxCorpusSize=2 MUST still evict lowest-energy entries to retain newly discovered edge inputs!
  const capped = runGuidedFuzz({
    seed: 777,
    iterations: 6000,
    maxInput: 6,
    maxCorpusSize: 2,
    initialSeeds: [[0x00, 0x00, 0x00]],
    execute: (input) => {
      const edges: string[] = ["e0"];
      if (input.length >= 1 && input[0] === 0x11) {
        edges.push("e1");
        if (input.length >= 2 && input[1] === 0x22) {
          edges.push("e2");
          if (input.length >= 3 && input[2] === 0x33) {
            edges.push("e3");
          }
        }
      }
      return { crashed: false, coverageEdges: edges };
    },
  });
  assert.equal(capped.ok, true);
  assert.equal(capped.corpusSize, 2);
  assert.equal(capped.uniqueEdges, 4, `tight maxCorpusSize=2 must still climb all 4 edges, got ${String(capped.uniqueEdges)}`);
});
