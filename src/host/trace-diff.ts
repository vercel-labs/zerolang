/**
 * Predict-before-run: compare a model's predicted trace with the trace the guest produced
 * and report the first divergence.
 *
 * A prediction is a list of steps. Each step gives `offset`, the byte offset of the
 * instruction inside the leaf, and any registers it claims to know. A register it leaves
 * out is not compared. The result names the first step whose offset differs, or whose
 * claimed register differs, which is the instruction an author has to look at. A count of
 * differing steps does not say which instruction to fix.
 *
 * Register values are 64-bit hex strings on both sides (`"0x2a"`), because a buffer
 * address does not survive a JSON number.
 */
import { TRACE_REGISTERS, type TraceStep } from "./protocol.ts";

/** One predicted step: an offset plus whichever registers the predictor commits to. */
export type PredictedStep = Record<string, string | number>;

/** One shape, always: `ok` says whether the prediction held. */
export type TraceDiff = {
  ok: boolean;
  /** Steps compared, or predicted when the run was shorter. */
  steps: number;
  /** First divergent step index, or -1 when the prediction held. */
  index: number;
  /**
   * `offset`: the predicted instruction is not the one at that step.
   * `register`: same instruction, different register value.
   * `missing`: the run ended before the predicted step.
   * `extra`: the run executed a step the prediction did not describe.
   */
  reason: string;
  offset: number | null;
  field: string | null;
  predicted: string | null;
  actual: string | null;
};

function match(steps: number): TraceDiff {
  return { ok: true, steps, index: -1, reason: "", offset: null, field: null, predicted: null, actual: null };
}

function diverge(index: number, reason: string, offset: number | null, field: string | null, predicted: string, actual: string, steps: number): TraceDiff {
  return { ok: false, steps, index, reason, offset, field, predicted, actual };
}

/** `42`, `"42"` and `"0x2a"` all name the same register value. */
export function normalizeRegister(value: string | number): string {
  if (typeof value === "number") return "0x" + Math.trunc(value).toString(16);
  const text: string = value.trim();
  if (text.startsWith("0x") || text.startsWith("0X")) return "0x" + text.slice(2).toLowerCase();
  const parsed: number = Number(text);
  if (Number.isFinite(parsed)) return "0x" + Math.trunc(parsed).toString(16);
  return text;
}

function offsetOf(step: PredictedStep): number | null {
  const raw: string | number | undefined = step["offset"];
  if (typeof raw === "number") return raw;
  if (typeof raw === "string") {
    const parsed: number = Number(raw);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function actualRegister(step: TraceStep, name: string): string {
  if (name === "rax") return step.rax;
  if (name === "rdi") return step.rdi;
  if (name === "rsi") return step.rsi;
  if (name === "rcx") return step.rcx;
  if (name === "rdx") return step.rdx;
  if (name === "r8") return step.r8;
  if (name === "r9") return step.r9;
  if (name === "r10") return step.r10;
  if (name === "r11") return step.r11;
  if (name === "rflags") return step.rflags;
  return "";
}

/**
 * Compare a prediction against an actual trace. A prediction that names fewer steps than
 * the machine executed is a divergence too: the model stopped describing behavior the
 * program still performs.
 */
export function diffTrace(predicted: readonly PredictedStep[], actual: readonly TraceStep[]): TraceDiff {
  const overlapping: number = predicted.length < actual.length ? predicted.length : actual.length;
  for (let i = 0; i < overlapping; i++) {
    const want: PredictedStep = predicted[i] as PredictedStep;
    const got: TraceStep = actual[i] as TraceStep;
    const wantOffset: number | null = offsetOf(want);
    if (wantOffset === null) {
      return diverge(i, "offset", null, "offset", String(want["offset"]), String(got.offset), actual.length);
    }
    if (wantOffset !== got.offset) {
      return diverge(i, "offset", got.offset, "offset", String(wantOffset), String(got.offset), actual.length);
    }
    for (const name of TRACE_REGISTERS) {
      const claimed: string | number | undefined = want[name];
      if (claimed === undefined) continue;
      const expected: string = normalizeRegister(claimed);
      const observed: string = normalizeRegister(actualRegister(got, name));
      if (expected !== observed) {
        return diverge(i, "register", got.offset, name, expected, observed, actual.length);
      }
    }
  }
  if (predicted.length > actual.length) {
    return diverge(actual.length, "missing", null, null, String(predicted.length), String(actual.length), predicted.length);
  }
  if (predicted.length < actual.length) {
    const next: TraceStep = actual[predicted.length] as TraceStep;
    return diverge(predicted.length, "extra", next.offset, null, String(predicted.length), String(actual.length), actual.length);
  }
  return match(actual.length);
}

type PredictionFile = { steps?: PredictedStep[] };

/* The only fields a prediction step may carry; any other field refuses the file. */
const PREDICTION_FIELDS: readonly string[] = ["offset", ...TRACE_REGISTERS];

/**
 * Rebuilds one step from its known fields. Unknown fields refuse the file rather
 * than dropping silently: a mistyped register name must not pass on offset alone,
 * and both runtimes enforce the same rule in this code instead of relying on the
 * strict binary's parse-time type check.
 */
function predictionStep(item: PredictedStep): PredictedStep | null {
  if (item === null || typeof item !== "object" || Array.isArray(item)) return null;
  for (const name of Object.keys(item)) {
    if (PREDICTION_FIELDS.indexOf(name) < 0) return null;
  }
  const step: PredictedStep = {};
  for (const name of PREDICTION_FIELDS) {
    const field: string | number | undefined = item[name];
    if (field === undefined) continue;
    if (typeof field === "string") {
      if (field.trim().length === 0) return null;
      step[name] = field;
    } else if (typeof field === "number") {
      if (Number.isFinite(field) === false) return null;
      step[name] = field;
    } else {
      return null;
    }
  }
  return step;
}

function predictionSteps(items: readonly PredictedStep[]): PredictedStep[] | null {
  const out: PredictedStep[] = [];
  for (const item of items) {
    const step = predictionStep(item);
    if (step === null) return null;
    out.push(step);
  }
  return out;
}

/** Parse a prediction file: a bare array, or `{"steps": [...]}`. */
export function parsePrediction(text: string): PredictedStep[] | null {
  let raw: PredictionFile | PredictedStep[];
  try {
    raw = JSON.parse(text) as PredictionFile | PredictedStep[];
  } catch {
    return null;
  }
  if (Array.isArray(raw)) return predictionSteps(raw);
  if (raw === null || typeof raw !== "object") return null;
  const file: PredictionFile = raw;
  if (Array.isArray(file.steps) === false) return null;
  return predictionSteps(file.steps as PredictedStep[]);
}
