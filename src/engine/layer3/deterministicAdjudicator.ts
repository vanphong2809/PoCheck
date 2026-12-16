import {
  Layer3AdjudicationSchema,
  type Layer3AdjudicationResult,
  type RiskSeverity,
} from "@/types/scan";
import type { RawFinding, VirtualRepo } from "@/engine/types";
import { deterministicDecodePayload } from "./deterministicDecoder";
import { generateVietnameseExplanation } from "./explanationGenerator";
import { matchRepoPurpose } from "./purposeMatcher";
import { evaluateStaticDeescalation } from "./staticDeescalator";

/**
 * Layer 3 Deterministic Code Adjudicator (Active when aiEnabled = false, or as graceful fallback).
 * Strictly conforms to the exact same Layer3AdjudicationResult Zod schema as Gemini Neon.
 */
export function runDeterministicAdjudication(
  repo: VirtualRepo,
  rawFindings: RawFinding[]
): Layer3AdjudicationResult {
  const fileMap = new Map(repo.files.map((f) => [f.path, f]));

  const adjudicatedFindings = rawFindings.map((finding) => {
    const file = fileMap.get(finding.file);
    const fileContent = file?.content;

    // 1. Check safe static de-escalation first (respects Hard Floor)
    const deescalation = evaluateStaticDeescalation(finding, fileContent);
    if (deescalation) {
      return {
        findingId: finding.id,
        ruleId: finding.ruleId,
        originalSeverity: finding.severity,
        finalSeverity: deescalation.newSeverity,
        adjustedWeight: deescalation.newWeight,
        isFalsePositive: deescalation.isFalsePositive,
        decodedPayload: finding.aiDecode.decoded,
        explanationVi: deescalation.reasonVi,
      };
    }

    // 2. Attempt recursive multi-layer payload decoding on the raw line / snippet
    const rawLine =
      fileContent?.split(/\r?\n/)[Math.max(0, finding.line - 1)] ??
      finding.code.map((c) => c.text).join("\n");
    const decodedResult =
      deterministicDecodePayload(rawLine) ??
      deterministicDecodePayload(finding.code.map((c) => c.text).join("\n"));

    let finalSeverity: RiskSeverity = finding.severity;
    let adjustedWeight = finding.weight;

    // Upgrade to CRITICAL if post-decode reveals a high-risk IOC (Webhook, SSH, raw IP, reverse shell)
    if (decodedResult?.hasCriticalIoc && finalSeverity !== "critical") {
      finalSeverity = "critical";
      adjustedWeight = Math.max(adjustedWeight, 92);
    }

    const decodedPayload = decodedResult
      ? `[Giải mã ${decodedResult.layersApplied.join(" → ")}] ${decodedResult.decodedText}${
          decodedResult.iocs.length > 0 ? ` | IOC: ${decodedResult.iocs.join(", ")}` : ""
        }`
      : finding.aiDecode.decoded;

    const explanationVi = generateVietnameseExplanation(finding, decodedResult);

    return {
      findingId: finding.id,
      ruleId: finding.ruleId,
      originalSeverity: finding.severity,
      finalSeverity,
      adjustedWeight,
      isFalsePositive: false,
      decodedPayload,
      explanationVi,
    };
  });

  // 3. Build effective findings view for Purpose Matcher
  const effectiveFindings: RawFinding[] = rawFindings.map((rf, idx) => {
    const adj = adjudicatedFindings[idx];
    return {
      ...rf,
      severity: adj.finalSeverity,
      weight: adj.isFalsePositive ? 0 : adj.adjustedWeight,
    };
  });

  const purpose = matchRepoPurpose(repo, effectiveFindings);

  const result: Layer3AdjudicationResult = {
    adjudicatorMode: "deterministic-code",
    claimedPurpose: purpose.claimedPurpose,
    actualBehavior: purpose.actualBehavior,
    purposeMismatch: purpose.purposeMismatch,
    confidenceLabel: purpose.confidenceLabel,
    adjudicatedFindings,
  };

  return Layer3AdjudicationSchema.parse(result);
}
