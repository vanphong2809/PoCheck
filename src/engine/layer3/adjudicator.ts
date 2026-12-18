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
  extraRawFindings?: RawFinding[];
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
  let resolvedModelId: string | undefined;
  let extraRawFindings: RawFinding[] = [];

  try {
    const adjudication = await runGeminiAdjudication(repo, rawFindings, settings, {
      ...options,
      onResolvedModel: (actualId, cascadedFrom) => {
        resolvedModelId = actualId;
        options.onResolvedModel?.(actualId, cascadedFrom);
      },
      onDiscoveredFindings: (discovered) => {
        extraRawFindings = discovered;
        options.onDiscoveredFindings?.(discovered);
      },
    });
    const displayLabel =
      resolvedModelId && !activeLabel.toLowerCase().includes(resolvedModelId.toLowerCase())
        ? `${activeLabel} (${resolvedModelId})`
        : activeLabel;

    return {
      adjudication,
      modelLabel: displayLabel,
      usedFallback: false,
      extraRawFindings,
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
