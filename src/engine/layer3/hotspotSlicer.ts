import path from "node:path";
import type { RawFinding, VirtualRepo } from "@/engine/types";
import { deterministicDecodePayload } from "./deterministicDecoder";

export interface HotspotSlice {
  findingId: string;
  ruleId: string;
  severity: string;
  file: string;
  line: number;
  isHardFloor: boolean;
  excerpt: string;
  preDecoded?: string;
  preDecodedIocs?: string[];
}

export interface HotspotBundle {
  readmeExcerpt: string;
  fileTreeSummary: string[];
  hotspots: HotspotSlice[];
  estimatedTokens: number;
  serializedUntrustedContext: string;
}

const MAX_README_CHARS = 3000;
const MAX_HOTSPOTS = 8;
const SLICE_LINE_RADIUS = 30;
const MAX_TOTAL_CONTEXT_CHARS = 68_000; // ~17,000 tokens (< 18,000 token budget)

const SEVERITY_WEIGHT: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

/**
 * Collapse long off-screen whitespace runs so Gemini clearly sees both the padding trap and the hidden code tail.
 */
function collapseLongWhitespace(line: string): string {
  const collapsed = line
    .replace(/ {40,}/g, (m) => ` [...${m.length} SPACES HIDDEN...] `)
    .replace(/\t{12,}/g, (m) => ` [...${m.length} TABS HIDDEN...] `);
  if (collapsed.length > 480) {
    return `${collapsed.slice(0, 220)} [...TRUNCATED ${collapsed.length} CHARS...] ${collapsed.slice(-200)}`;
  }
  return collapsed;
}

/**
 * Build a compact, token-budgeted (< 18,000 tokens) Hotspot Bundle for Gemini Neon.
 * Includes README excerpt, compact file tree, top 8 hotspots (+/- 30 lines), and deterministic pre-decodings.
 */
export function buildHotspotBundle(
  repo: VirtualRepo,
  rawFindings: RawFinding[]
): HotspotBundle {
  const readmeFile = repo.files.find((f) => /^readme(\.[a-z0-9]+)?$/i.test(path.basename(f.path)));
  const readmeExcerpt = (readmeFile?.content ?? "(Không có tệp README.md)").slice(0, MAX_README_CHARS);

  const fileMap = new Map(repo.files.map((f) => [f.path, f]));
  const flaggedPaths = new Set(rawFindings.map((f) => f.file));

  // Prioritize flagged files & root config manifests in the file tree summary (max 120 entries)
  const sortedPaths = [...repo.files]
    .sort((a, b) => {
      const aFlag = flaggedPaths.has(a.path) ? 1 : 0;
      const bFlag = flaggedPaths.has(b.path) ? 1 : 0;
      if (aFlag !== bFlag) return bFlag - aFlag;
      return a.path.length - b.path.length;
    })
    .slice(0, 120)
    .map((f) => `${f.path}${f.isForkModified ? " [FORK-DIFF]" : ""}${f.isBinary ? " [BINARY]" : ""}`);

  // Pick top 8 highest-priority findings for full code slicing
  const topFindings = [...rawFindings]
    .filter((f) => !f.isModifierOnly)
    .sort((a, b) => {
      const sevDiff = (SEVERITY_WEIGHT[b.severity] ?? 0) - (SEVERITY_WEIGHT[a.severity] ?? 0);
      if (sevDiff !== 0) return sevDiff;
      return b.weight - a.weight;
    })
    .slice(0, MAX_HOTSPOTS);

  const hotspots: HotspotSlice[] = topFindings.map((finding) => {
    const file = fileMap.get(finding.file);
    let excerpt = finding.code.map((c) => `${c.num}: ${collapseLongWhitespace(c.text)}`).join("\n");
    let rawTargetLine = finding.code.find((c) => c.num === finding.line)?.text ?? "";

    if (file?.content) {
      const lines = file.content.split(/\r?\n/);
      const clampedLine = Math.max(1, Math.min(finding.line, lines.length));
      rawTargetLine = lines[clampedLine - 1] ?? rawTargetLine;
      const start = Math.max(1, clampedLine - SLICE_LINE_RADIUS);
      const end = Math.min(lines.length, clampedLine + SLICE_LINE_RADIUS);
      const sliceLines: string[] = [];
      for (let ln = start; ln <= end; ln++) {
        const marker = ln === clampedLine ? ">>>" : "   ";
        sliceLines.push(`${marker} ${ln}: ${collapseLongWhitespace(lines[ln - 1] ?? "")}`);
      }
      excerpt = sliceLines.join("\n");
    }

    const decoded =
      deterministicDecodePayload(rawTargetLine) ??
      deterministicDecodePayload(finding.code.map((c) => c.text).join("\n"));

    return {
      findingId: finding.id,
      ruleId: finding.ruleId,
      severity: finding.severity,
      file: finding.file,
      line: finding.line,
      isHardFloor: Boolean(finding.isHardFloor),
      excerpt: excerpt.slice(0, 5200),
      preDecoded: decoded
        ? `[${decoded.layersApplied.join(" -> ")}] ${decoded.decodedText}`
        : undefined,
      preDecodedIocs: decoded?.iocs,
    };
  });

  const payloadObj = {
    repository: {
      fullName: repo.metadata.fullName,
      branch: repo.metadata.branch,
      primaryLanguage: repo.metadata.primaryLanguage,
      isFork: repo.metadata.isFork,
      forkModifiedFiles: repo.metadata.forkModifiedFiles.slice(0, 30),
      stars: repo.metadata.stars,
      ownerAccountAgeDays: repo.metadata.ownerAccountAgeDays,
      description: repo.metadata.description,
    },
    readmeExcerpt,
    fileTreeSummary: sortedPaths,
    allFindingsMetadata: rawFindings.map((f) => ({
      findingId: f.id,
      ruleId: f.ruleId,
      severity: f.severity,
      weight: f.weight,
      isHardFloor: Boolean(f.isHardFloor),
      file: f.file,
      line: f.line,
      title: f.title,
      tag: f.tag,
    })),
    hotspotCodeSlices: hotspots,
  };

  let serialized = JSON.stringify(payloadObj, null, 2);
  if (serialized.length > MAX_TOTAL_CONTEXT_CHARS) {
    serialized = `${serialized.slice(0, MAX_TOTAL_CONTEXT_CHARS)}\n... [TRUNCATED TO FIT 18K TOKEN BUDGET]`;
  }

  return {
    readmeExcerpt,
    fileTreeSummary: sortedPaths,
    hotspots,
    estimatedTokens: Math.ceil(serialized.length / 4),
    serializedUntrustedContext: serialized,
  };
}
