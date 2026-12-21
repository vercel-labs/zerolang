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
import { ARM64_TRACE_REGISTERS, TRACE_REGISTERS, type TraceStep } from "./protocol.ts";
import { asArr, asObj, objGet, parseJson, type JsonValue } from "../catalog/json.ts";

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
  if (name === "rax") return step.rax ?? "";
  if (name === "rdi") return step.rdi ?? "";
  if (name === "rsi") return step.rsi ?? "";
  if (name === "rcx") return step.rcx ?? "";
  if (name === "rdx") return step.rdx ?? "";
  if (name === "r8") return step.r8 ?? "";
  if (name === "r9") return step.r9 ?? "";
  if (name === "r10") return step.r10 ?? "";
  if (name === "r11") return step.r11 ?? "";
  if (name === "rflags") return step.rflags ?? "";
  if (name === "x0") return step.x0 ?? "";
  if (name === "x1") return step.x1 ?? "";
  if (name === "x2") return step.x2 ?? "";
  if (name === "x3") return step.x3 ?? "";
  if (name === "x4") return step.x4 ?? "";
  if (name === "x5") return step.x5 ?? "";
  if (name === "x6") return step.x6 ?? "";
  if (name === "x7") return step.x7 ?? "";
  if (name === "sp") return step.sp ?? "";
  if (name === "nzcv") return step.nzcv ?? "";
  return "";
}

/**
 * Compare a prediction against an actual trace. A prediction that names fewer steps than
 * the machine executed is a divergence too: the model stopped describing behavior the
 * program still performs.
 */
export function diffTrace(
  predicted: readonly PredictedStep[],
  actual: readonly TraceStep[],
  registers: readonly string[] = TRACE_REGISTERS,
): TraceDiff {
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
    for (const name of registers) {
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

function isKnownStepField(name: string): boolean {
  if (name === "offset") return true;
  if (TRACE_REGISTERS.indexOf(name) >= 0) return true;
  return ARM64_TRACE_REGISTERS.indexOf(name) >= 0;
}

/** A field value the format allows: a finite number, or a non-empty string. */
function stepValue(value: JsonValue | null): string | number | null {
  if (value === null) return null;
  if (value.kind === "num") return Number.isFinite(value.value) ? value.value : null;
  if (value.kind === "str") return value.value.length > 0 ? value.value : null;
  return null;
}

/**
 * One step, rebuilt over the fields a step may name, or null when it is not a usable
 * step. A field the format does not define is refused rather than dropped: a mistyped
 * register name must not pass on `offset` alone.
 */
function checkedStep(value: JsonValue): PredictedStep | null {
  const raw = asObj(value);
  if (raw === null) {
    return null;
  }
  const offset = stepValue(objGet(raw, "offset"));
  if (offset === null) {
    return null;
  }
  const step: PredictedStep = { offset };
  for (let i = 0; i < raw.keys.length; i++) {
    const name = raw.keys[i] as string;
    if (name === "offset") {
      continue;
    }
    if (isKnownStepField(name) === false) {
      return null;
    }
    const field = stepValue(raw.values[i] as JsonValue);
    if (field === null) {
      return null;
    }
    step[name] = field;
  }
  return step;
}

/**
 * Parse a prediction file: a bare array, or `{"steps": [...]}`. Every step is checked,
 * so a malformed step refuses the file here instead of reaching the comparison, and both
 * runtimes refuse the same files. A field outside the format is a refusal, not a value
 * to ignore. Top-level fields other than `steps` are ignored.
 */
export function parsePrediction(text: string): PredictedStep[] | null {
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return null;
  }
  let list = asArr(parsed.value);
  if (list === null) {
    const file = asObj(parsed.value);
    if (file === null) {
      return null;
    }
    list = asArr(objGet(file, "steps"));
  }
  if (list === null) {
    return null;
  }
  const steps: PredictedStep[] = [];
  for (const item of list) {
    const step = checkedStep(item);
    if (step === null) {
      return null;
    }
    steps.push(step);
  }
  return steps;
}
