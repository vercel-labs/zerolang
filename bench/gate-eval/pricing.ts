/**
 * API token pricing and USD cost accounting for `bench/gate-eval/`.
 *
 * Default rates are pinned per-token USD rates from Vercel AI Gateway
 * (`https://ai-gateway.vercel.sh/v1/models`, snapshot 2026-12-24).
 * Callers may supply `--pricing-file <path>` to override or extend rates.
 */
import { readFileSync } from "node:fs";

export type PriceTier = {
  readonly min: number;
  readonly max?: number;
  readonly cost: number;
};

export type ModelPricing = {
  readonly model: string;
  readonly source: string;
  readonly inputPerToken: number;
  readonly outputPerToken: number;
  readonly cacheReadPerToken: number;
  readonly cacheWritePerToken: number;
  readonly inputTiers?: readonly PriceTier[];
  readonly outputTiers?: readonly PriceTier[];
  readonly cacheReadTiers?: readonly PriceTier[];
  readonly cacheWriteTiers?: readonly PriceTier[];
};

export type TokenUsage = {
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly cacheReadTokens: number;
  readonly cacheWriteTokens: number;
};

export type CostBreakdown = {
  readonly model: string;
  readonly pricingSource: string;
  readonly uncachedInputTokens: number;
  readonly cacheReadTokens: number;
  readonly cacheWriteTokens: number;
  readonly outputTokens: number;
  /** Effective USD cost accounting for cache reads and cache writes. */
  readonly costUsd: number;
  /** List-price USD cost without cache discounts (for sensitivity reporting). */
  readonly costUsdUncached: number;
};

export const DEFAULT_MODEL_PRICING: Readonly<Record<string, ModelPricing>> = {
  "google/gemini-4-neon": {
    model: "google/gemini-4-neon",
    source: "ai-gateway-v1-models-2026-12-24",
    inputPerToken: 0.000003,
    outputPerToken: 0.000015,
    cacheReadPerToken: 0.00000015,
    cacheWritePerToken: 0.000003,
  },
  "openai/gpt-6.3-astra": {
    model: "openai/gpt-6.3-astra",
    source: "ai-gateway-v1-models-2026-12-24",
    inputPerToken: 0.000008,
    outputPerToken: 0.00004,
    cacheReadPerToken: 0.0000004,
    cacheWritePerToken: 0.00001,
    inputTiers: [
      { min: 0, max: 272001, cost: 0.000008 },
      { min: 272001, cost: 0.000016 },
    ],
    outputTiers: [
      { min: 0, max: 272001, cost: 0.00004 },
      { min: 272001, cost: 0.00006 },
    ],
    cacheReadTiers: [
      { min: 0, max: 272001, cost: 0.0000004 },
      { min: 272001, cost: 0.0000008 },
    ],
    cacheWriteTiers: [
      { min: 0, max: 272001, cost: 0.00001 },
      { min: 272001, cost: 0.00002 },
    ],
  },
  "mock-offline": {
    model: "mock-offline",
    source: "mock-synthetic",
    inputPerToken: 0.000003,
    outputPerToken: 0.000015,
    cacheReadPerToken: 0.00000015,
    cacheWritePerToken: 0.000003,
  },
};

function selectTierRate(
  baseRate: number,
  tiers: readonly PriceTier[] | undefined,
  contextTokens: number,
): number {
  if (tiers === undefined || tiers.length === 0) {
    return baseRate;
  }
  for (let i = 0; i < tiers.length; i++) {
    const tier = tiers[i] as PriceTier;
    const aboveMin = contextTokens >= tier.min;
    const belowMax = tier.max === undefined || contextTokens < tier.max;
    if (aboveMin && belowMax) {
      return tier.cost;
    }
  }
  return baseRate;
}

export function loadPricingTable(
  pricingFilePath: string | null,
): Record<string, ModelPricing> {
  const table: Record<string, ModelPricing> = { ...DEFAULT_MODEL_PRICING };
  if (pricingFilePath === null || pricingFilePath.length === 0) {
    return table;
  }
  const raw = JSON.parse(readFileSync(pricingFilePath, "utf8")) as Record<string, unknown>;
  for (const [id, entry] of Object.entries(raw)) {
    if (id === "__proto__" || id === "constructor" || id === "prototype") {
      continue;
    }
    if (typeof entry !== "object" || entry === null) {
      continue;
    }
    const obj = entry as Record<string, unknown>;
    const input = Number(obj["inputPerToken"] ?? obj["input"]);
    const output = Number(obj["outputPerToken"] ?? obj["output"]);
    const cacheRead = Number(obj["cacheReadPerToken"] ?? obj["input_cache_read"] ?? input);
    const cacheWrite = Number(obj["cacheWritePerToken"] ?? obj["input_cache_write"] ?? input);
    if (!Number.isFinite(input) || !Number.isFinite(output) || input < 0 || output < 0) {
      throw new Error(`Invalid pricing entry for model ${id}`);
    }
    table[id] = {
      model: id,
      source: String(obj["source"] ?? pricingFilePath),
      inputPerToken: input,
      outputPerToken: output,
      cacheReadPerToken: Number.isFinite(cacheRead) && cacheRead >= 0 ? cacheRead : input,
      cacheWritePerToken: Number.isFinite(cacheWrite) && cacheWrite >= 0 ? cacheWrite : input,
    };
  }
  return table;
}

export function resolvePricing(
  model: string,
  table: Readonly<Record<string, ModelPricing>> = DEFAULT_MODEL_PRICING,
): ModelPricing {
  const found = table[model];
  if (found === undefined) {
    throw new Error(`No API pricing configured for model "${model}"`);
  }
  return found;
}

export function computeApiCost(
  model: string,
  usage: TokenUsage,
  table: Readonly<Record<string, ModelPricing>> = DEFAULT_MODEL_PRICING,
  avgContextTokens?: number,
): CostBreakdown {
  const pricing = resolvePricing(model, table);
  const input = Math.max(0, usage.inputTokens);
  const output = Math.max(0, usage.outputTokens);
  const cacheRead = Math.min(input, Math.max(0, usage.cacheReadTokens));
  const cacheWrite = Math.min(Math.max(0, input - cacheRead), Math.max(0, usage.cacheWriteTokens));
  const uncachedInput = Math.max(0, input - cacheRead - cacheWrite);

  // For multi-turn sessions, per-request context is smaller than summed input_tokens.
  const tierCtx = avgContextTokens ?? Math.min(input, 200_000);
  const inRate = selectTierRate(pricing.inputPerToken, pricing.inputTiers, tierCtx);
  const outRate = selectTierRate(pricing.outputPerToken, pricing.outputTiers, tierCtx);
  const readRate = selectTierRate(pricing.cacheReadPerToken, pricing.cacheReadTiers, tierCtx);
  const writeRate = selectTierRate(pricing.cacheWritePerToken, pricing.cacheWriteTiers, tierCtx);

  const costUsd =
    uncachedInput * inRate +
    cacheRead * readRate +
    cacheWrite * writeRate +
    output * outRate;

  const costUsdUncached = input * inRate + output * outRate;

  return {
    model,
    pricingSource: pricing.source,
    uncachedInputTokens: uncachedInput,
    cacheReadTokens: cacheRead,
    cacheWriteTokens: cacheWrite,
    outputTokens: output,
    costUsd: Number(costUsd.toFixed(6)),
    costUsdUncached: Number(costUsdUncached.toFixed(6)),
  };
}
