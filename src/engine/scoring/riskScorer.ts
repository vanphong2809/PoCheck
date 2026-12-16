import type {
  AdjudicatorMode,
  Finding,
  Layer3AdjudicationResult,
  RiskSeverity,
  RuleId,
} from "@/types/scan";
import type { RawFinding } from "@/engine/types";

export interface RiskScoringOutput {
  score: number;
  level: RiskSeverity;
  levelLabel: string;
  actionTitle: string;
  actionDesc: string;
  findings: Finding[];
  counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  ceilingApplied: boolean;
  hardFloorApplied: boolean;
}

const SEVERITY_RANK: Record<RiskSeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

/**
 * Classify numeric score (0-100) into the 4 PoCheck severity tiers.
 */
export function classifyRiskTier(score: number): {
  level: RiskSeverity;
  levelLabel: string;
  actionTitle: string;
  actionDesc: string;
} {
  if (score >= 80) {
    return {
      level: "critical",
      levelLabel: "CẤP 4 — CRITICAL (NGUY HIỂM CAO)",
      actionTitle: "TUYỆT ĐỐI KHÔNG CLONE / KHÔNG CHẠY",
      actionDesc:
        "Xác nhận mẫu mã độc: bẫy tự chạy khi mở IDE/AI Agent, giấu payload tàng hình hoặc đánh cắp khóa/ví Crypto gửi ra ngoài mạng.",
    };
  }
  if (score >= 55) {
    return {
      level: "high",
      levelLabel: "CẤP 3 — HIGH (ĐÁNG NGỜ MẠNH)",
      actionTitle: "KHÔNG CHẠY TRÊN MÁY CHÍNH",
      actionDesc:
        "Phát hiện mã bị làm rối (entropy cao), thay đổi bất thường trong bản Fork, nhị phân không mã nguồn hoặc gói Typosquatting. Chỉ kiểm thử trong Docker Sandbox cô lập.",
    };
  }
  if (score >= 25) {
    return {
      level: "medium",
      levelLabel: "CẤP 2 — MEDIUM (CẦN LƯU Ý)",
      actionTitle: "XEM NHANH TRƯỚC KHI CHẠY",
      actionDesc:
        "Dự án có script cài đặt/biên dịch hoặc lỗ hổng phiên bản thư viện cũ (CVE), chưa thấy hành vi đánh cắp dữ liệu cố ý. Nên dùng --ignore-scripts khi cài.",
    };
  }
  return {
    level: "low",
    levelLabel: "CẤP 1 — CLEAN (ÍT RỦI RO)",
    actionTitle: "AN TOÀN ĐỂ CLONE",
    actionDesc:
      "Mã nguồn minh bạch, hành vi khớp mô tả README.md, không có bẫy tự chạy nguy hiểm và không phát hiện dấu hiệu đánh cắp dữ liệu.",
  };
}

/**
 * Non-linear Risk Scoring Engine aligned with SCAN_RULES_SPEC.md Section 4:
 *  1. Merge Layer 3 adjudication results while enforcing Hard Floor immutability.
 *  2. Gate META-002 / META-003 modifiers (only active when code has MEDIUM+ finding).
 *  3. Deduplicate repeated findings per RuleId (100% + 15% + 15%, capped at 1.3x).
 *  4. Apply diminishing-returns aggregation: w1 + 0.35*w2 + 0.20*w3 + 0.10*(w4..w6).
 *  5. Apply Benign Ceiling Gate (Max 20 when no MEDIUM+) & Malware Hard Floor Gate (Min 85 when CRITICAL verified).
 */
export function computeRiskScore(
  rawFindings: RawFinding[],
  adjudication?: Layer3AdjudicationResult
): RiskScoringOutput {
  const mode: AdjudicatorMode = adjudication?.adjudicatorMode ?? "deterministic-code";
  const adjMap = new Map(
    (adjudication?.adjudicatedFindings ?? []).map((item) => [item.findingId, item])
  );

  interface EffectiveEntry {
    raw: RawFinding;
    finding: Finding;
    effectiveWeight: number;
    isFalsePositive: boolean;
  }

  const entries: EffectiveEntry[] = rawFindings.map((raw) => {
    const adj = adjMap.get(raw.id);
    let finalSeverity: RiskSeverity = adj ? adj.finalSeverity : raw.severity;
    let adjustedWeight = adj ? adj.adjustedWeight : raw.weight;
    let isFalsePositive = adj ? adj.isFalsePositive : false;

    // Hard Floor immutability: AI or code adjudicator CANNOT downgrade physical malware traps below HIGH (70)
    if (raw.isHardFloor) {
      isFalsePositive = false;
      if (SEVERITY_RANK[finalSeverity] < SEVERITY_RANK.high) {
        finalSeverity = raw.severity === "critical" ? "critical" : "high";
      }
      adjustedWeight = Math.max(adjustedWeight, raw.severity === "critical" ? 85 : 70);
    }

    const isDeescalated =
      Boolean(adj) &&
      !raw.isHardFloor &&
      (isFalsePositive || SEVERITY_RANK[finalSeverity] < SEVERITY_RANK[raw.severity]);

    const finding: Finding = {
      id: raw.id,
      ruleId: raw.ruleId,
      severity: finalSeverity,
      layer: raw.layer,
      weight: isFalsePositive ? 0 : adjustedWeight,
      title: raw.title,
      file: raw.file,
      line: raw.line,
      column: raw.column,
      tag: raw.tag,
      code: raw.code,
      isDeescalated,
      aiDecode: {
        mode,
        decoded: adj?.decodedPayload || raw.aiDecode.decoded,
        reason: adj?.explanationVi || raw.aiDecode.reason,
      },
    };

    return {
      raw,
      finding,
      effectiveWeight: isFalsePositive ? 0 : adjustedWeight,
      isFalsePositive,
    };
  });

  // Active non-false-positive entries
  const activeEntries = entries.filter((e) => !e.isFalsePositive && e.effectiveWeight > 0);
  const codeEntries = activeEntries.filter((e) => !e.raw.isModifierOnly);
  const modifierEntries = activeEntries.filter((e) => Boolean(e.raw.isModifierOnly));

  const hasMediumOrHigherCodeFinding = codeEntries.some(
    (e) => SEVERITY_RANK[e.finding.severity] >= SEVERITY_RANK.medium
  );
  const hasVerifiedCritical = codeEntries.some((e) => e.finding.severity === "critical");

  // Step 1: RuleId Deduplication (100% max + 15% of 2nd + 15% of 3rd, max 1.3x)
  const groupedByRule = new Map<RuleId, number[]>();
  for (const entry of codeEntries) {
    const arr = groupedByRule.get(entry.finding.ruleId) ?? [];
    arr.push(entry.effectiveWeight);
    groupedByRule.set(entry.finding.ruleId, arr);
  }

  const ruleScores: number[] = [];
  for (const weights of groupedByRule.values()) {
    weights.sort((a, b) => b - a);
    const w1 = weights[0] ?? 0;
    const w2 = weights[1] ?? 0;
    const w3 = weights[2] ?? 0;
    const dedupScore = Math.min(100, Math.min(w1 * 1.3, w1 + 0.15 * w2 + 0.15 * w3));
    ruleScores.push(dedupScore);
  }

  // Step 2: Diminishing-Returns Aggregation
  ruleScores.sort((a, b) => b - a);
  let rawScore = 0;
  if (ruleScores.length >= 1) rawScore += ruleScores[0];
  if (ruleScores.length >= 2) rawScore += 0.35 * ruleScores[1];
  if (ruleScores.length >= 3) rawScore += 0.2 * ruleScores[2];
  for (let i = 3; i < Math.min(ruleScores.length, 6); i++) {
    rawScore += 0.1 * ruleScores[i];
  }

  // Step 3: Contextual Metadata Modifier Boost (META-002 / META-003 only count if code already has MEDIUM+ issue)
  if (hasMediumOrHigherCodeFinding && modifierEntries.length > 0) {
    const modBoost = Math.min(
      15,
      modifierEntries.reduce((acc, e) => acc + e.effectiveWeight, 0)
    );
    rawScore += modBoost;
  }

  // Step 4: Two-Sided Ceiling & Floor Gates
  let ceilingApplied = false;
  let hardFloorApplied = false;

  if (!hasMediumOrHigherCodeFinding) {
    if (rawScore > 20) {
      rawScore = 20;
      ceilingApplied = true;
    }
  }

  if (hasVerifiedCritical && rawScore < 85) {
    rawScore = 85;
    hardFloorApplied = true;
  }

  const finalScore = Math.round(Math.max(0, Math.min(100, rawScore)));
  const tier = classifyRiskTier(finalScore);

  // Return non-false-positive findings sorted by severity desc, then weight desc
  const visibleFindings = entries
    .filter((e) => !e.isFalsePositive)
    .map((e) => e.finding)
    .sort((a, b) => {
      const rankDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      if (rankDiff !== 0) return rankDiff;
      return b.weight - a.weight;
    });

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of visibleFindings) {
    counts[f.severity] += 1;
  }

  return {
    score: finalScore,
    level: tier.level,
    levelLabel: tier.levelLabel,
    actionTitle: tier.actionTitle,
    actionDesc: tier.actionDesc,
    findings: visibleFindings,
    counts,
    ceilingApplied,
    hardFloorApplied,
  };
}
