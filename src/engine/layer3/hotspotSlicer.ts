import { findPrimaryReadmeFile, type RawFinding, type VirtualRepo } from "@/engine/types";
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
  entryPointSlices: Array<{ file: string; excerpt: string }>;
  estimatedTokens: number;
  serializedUntrustedContext: string;
}

const ENTRYPOINT_PRIORITY_RE =
  /(?:^|\/)(?:package\.json|setup\.py|pyproject\.toml|build\.rs|makefile|dockerfile|install\.(?:sh|py|js|ps1)|postinstall\.(?:sh|py|js)|index\.(?:[jt]sx?|mjs|cjs)|main\.(?:py|go|rs|[jt]sx?)|cli\.(?:py|[jt]s)|app\.(?:py|[jt]sx?)|server\.(?:py|[jt]s))$/i;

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
  const readmeFile = findPrimaryReadmeFile(repo);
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

  // When static hotspots < MAX_HOTSPOTS, also slice key entry-point/manifest files so Gemini AI
  // genuinely inspects executable code even if Layer 1 & 2 regexes had 0 matches!
  const remainingSlots = Math.max(0, 6 - hotspots.length);
  const entryPointSlices: Array<{ file: string; excerpt: string }> = [];
  if (remainingSlots > 0) {
    const alreadySliced = new Set(hotspots.map((h) => h.file));
    const candidateFiles = repo.files
      .filter(
        (f) =>
          !f.isBinary &&
          Boolean(f.content) &&
          !alreadySliced.has(f.path) &&
          !/readme/i.test(f.path)
      )
      .sort((a, b) => {
        const aPrio = ENTRYPOINT_PRIORITY_RE.test(a.path) ? 1 : 0;
        const bPrio = ENTRYPOINT_PRIORITY_RE.test(b.path) ? 1 : 0;
        if (aPrio !== bPrio) return bPrio - aPrio;
        const aFork = a.isForkModified ? 1 : 0;
        const bFork = b.isForkModified ? 1 : 0;
        if (aFork !== bFork) return bFork - aFork;
        return a.path.length - b.path.length;
      })
      .slice(0, remainingSlots);

    for (const file of candidateFiles) {
      const lines = (file.content ?? "").split(/\r?\n/).slice(0, 90);
      const numbered = lines
        .map((ln, idx) => `   ${idx + 1}: ${collapseLongWhitespace(ln)}`)
        .join("\n")
        .slice(0, 4000);
      entryPointSlices.push({ file: file.path, excerpt: numbered });
    }
  }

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
    entryPointCodeSlices: entryPointSlices,
  };

  let serialized = JSON.stringify(payloadObj, null, 2);
  if (serialized.length > MAX_TOTAL_CONTEXT_CHARS) {
    serialized = `${serialized.slice(0, MAX_TOTAL_CONTEXT_CHARS)}\n... [TRUNCATED TO FIT 18K TOKEN BUDGET]`;
  }

  return {
    readmeExcerpt,
    fileTreeSummary: sortedPaths,
    hotspots,
    entryPointSlices,
    estimatedTokens: Math.ceil(serialized.length / 4),
    serializedUntrustedContext: serialized,
  };
}
