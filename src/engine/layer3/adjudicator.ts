import { getActiveModelLabel } from "@/config/defaultRulesConfig";
import type { Layer3AdjudicationResult, ScanSettings } from "@/types/scan";
import type { RawFinding, VirtualRepo } from "@/engine/types";
import { runDeterministicAdjudication } from "./deterministicAdjudicator";
import {
  runGeminiAdjudication,
  type GeminiAdjudicationOptions,
} from "./geminiAdjudicator";

export interface AdjudicationDispatchResult {
  adjudication: Layer3AdjudicationResult;
  modelLabel: string;
  usedFallback: boolean;
  fallbackReason?: string;
}

/**
 * Dual-Mode Layer 3 Dispatcher:
 *  - aiEnabled = false -> runs Deterministic Code Engine directly (0 token, offline)
 *  - aiEnabled = true  -> runs Gemini Neon; automatically falls back gracefully to
 *                         Deterministic Code Engine if API key is missing, quota exceeded, or network fails.
 */
export async function adjudicateFindings(
  repo: VirtualRepo,
  rawFindings: RawFinding[],
  settings: ScanSettings,
  options: GeminiAdjudicationOptions = {}
): Promise<AdjudicationDispatchResult> {
  if (!settings.aiEnabled) {
    const adjudication = runDeterministicAdjudication(repo, rawFindings);
    return {
      adjudication,
      modelLabel: "Deterministic Code Engine (AI: Tắt)",
      usedFallback: false,
    };
  }

  const activeLabel = getActiveModelLabel(settings);

  try {
    const adjudication = await runGeminiAdjudication(repo, rawFindings, settings, options);
    return {
      adjudication,
      modelLabel: activeLabel,
      usedFallback: false,
    };
  } catch (err) {
    const reason =
      err instanceof Error ? err.message : "Không thể kết nối tới Gemini API.";
    const fallback = runDeterministicAdjudication(repo, rawFindings);
    return {
      adjudication: fallback,
      modelLabel: `Deterministic Code Engine (Fallback từ ${activeLabel})`,
      usedFallback: true,
      fallbackReason: reason,
    };
  }
}
