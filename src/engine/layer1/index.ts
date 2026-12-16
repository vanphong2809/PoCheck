import { scanRepoMetadata } from "@/engine/ingestion/githubMetadata";
import { scanAiAgentTraps } from "@/engine/layer1/aiAgentTraps";
import { scanBinariesAndArchives } from "@/engine/layer1/binaryDetector";
import { scanIdeTraps } from "@/engine/layer1/ideTraps";
import { scanLifecycleHooks } from "@/engine/layer1/lifecycleHooks";
import type { Layer1Result, RawFinding, VirtualRepo } from "@/engine/types";
import type { ScanSettings } from "@/types/scan";

const SEVERITY_RANK: Record<"critical" | "high" | "medium" | "low", number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

/**
 * Orchestrate all Layer 1 detectors:
 * - META-001..003 (Metadata, Fork Diff, Lure profile)
 * - IDE-001..006  (.vscode, Xcode, MSBuild, JetBrains, direnv, .gitmodules)
 * - AI-001..003   (.cursor/mcp.json, autoApprove, Agent Prompt Injection)
 * - HOOK-001..005 (package.json, setup.py/.pth, build.rs, go:generate, Docker)
 * - BIN-001..002  (Disguised executable Magic Bytes, Password-protected archive lures)
 */
export function runLayer1Scan(
  repo: VirtualRepo,
  settings: Pick<ScanSettings, "enableAutoRunHooks">
): Layer1Result {
  const findings: RawFinding[] = [];

  findings.push(...scanRepoMetadata(repo));
  findings.push(...scanBinariesAndArchives(repo));

  if (settings.enableAutoRunHooks) {
    findings.push(...scanIdeTraps(repo));
    findings.push(...scanAiAgentTraps(repo));
    findings.push(...scanLifecycleHooks(repo));
  }

  const priorityFilesSet = new Set<string>(repo.metadata.forkModifiedFiles);
  const autoRunFiles = new Map<
    string,
    { status: "critical" | "high" | "medium"; badge: string }
  >();

  for (const f of findings) {
    if (f.file && f.file !== "GitHub Metadata") {
      priorityFilesSet.add(f.file);
    }
    if (f.referencedFile) {
      priorityFilesSet.add(f.referencedFile);
    }

    if (
      f.file &&
      f.file !== "GitHub Metadata" &&
      (f.severity === "critical" || f.severity === "high" || f.severity === "medium")
    ) {
      const existing = autoRunFiles.get(f.file);
      if (!existing || SEVERITY_RANK[f.severity] > SEVERITY_RANK[existing.status]) {
        autoRunFiles.set(f.file, {
          status: f.severity,
          badge: f.tag,
        });
      }
    }
  }

  return {
    findings,
    priorityFiles: Array.from(priorityFilesSet),
    autoRunFiles,
  };
}
