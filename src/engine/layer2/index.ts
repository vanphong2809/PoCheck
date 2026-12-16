import type { ScanSettings } from "@/types/scan";
import type { RawFinding, VirtualFile, VirtualRepo } from "@/engine/types";
import { scanBehaviorTriads } from "./behaviorTriad";
import { scanEntropyAndSvg } from "./entropyAndSvg";
import { scanUnicodeAndWhitespace } from "./unicodeStego";

export interface Layer2ScanOptions {
  entropyThreshold: number;
  sensitiveDomains: string;
  /** High-priority files (e.g. fork-modified or referenced by Layer 1 hooks) scanned first */
  priorityFiles?: string[];
}

/**
 * Reorder virtual repo files so priorityFiles (fork diffs, hook targets) appear first.
 */
function buildPrioritizedRepo(repo: VirtualRepo, priorityFiles?: string[]): {
  prioritizedRepo: VirtualRepo;
  orderedFiles: VirtualFile[];
} {
  if (!priorityFiles || priorityFiles.length === 0) {
    return { prioritizedRepo: repo, orderedFiles: repo.files };
  }
  const prioritySet = new Set(priorityFiles.map((p) => p.replace(/^\.?\//, "")));
  const high: VirtualFile[] = [];
  const rest: VirtualFile[] = [];

  for (const file of repo.files) {
    if (file.isForkModified || prioritySet.has(file.path)) {
      high.push(file);
    } else {
      rest.push(file);
    }
  }
  const orderedFiles = [...high, ...rest];
  return {
    prioritizedRepo: { ...repo, files: orderedFiles },
    orderedFiles,
  };
}

/**
 * Run all Layer 2 static analysis scanners:
 *  - Unicode Steganography (GlassWorm Variation Selectors, BiDi Trojan Source, Homoglyphs) & Off-Screen Padding (OBF-001..003)
 *  - Context-Aware Shannon Entropy, Anti-Spoofing .min.js & SVG Stego (OBF-005)
 *  - Multi-Language Source -> Transform -> Sink Behavioral Triads (OBF-004, EXFIL-001..005)
 */
export function runLayer2Scan(
  repo: VirtualRepo,
  settings: Pick<ScanSettings, "entropyThreshold" | "sensitiveDomains">,
  priorityFiles?: string[]
): RawFinding[] {
  const { prioritizedRepo, orderedFiles } = buildPrioritizedRepo(repo, priorityFiles);

  const findings: RawFinding[] = [
    ...scanUnicodeAndWhitespace(prioritizedRepo),
    ...scanEntropyAndSvg(prioritizedRepo, settings.entropyThreshold),
    ...scanBehaviorTriads(prioritizedRepo, settings, orderedFiles),
  ];

  return findings;
}

export { scanUnicodeAndWhitespace } from "./unicodeStego";
export { computeShannonEntropy, scanEntropyAndSvg } from "./entropyAndSvg";
export { isPrivateOrLocalIp, scanBehaviorTriads } from "./behaviorTriad";
export {
  extractDependencies,
  detectTyposquatTarget,
  runDependencyAudit,
} from "./dependencyAudit";
