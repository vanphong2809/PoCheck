import { z } from "zod";

/**
 * 28 Rule IDs aligned with SCAN_RULES_SPEC.md
 */
export const RULE_IDS = [
  // Nhóm 1: IDE Zero-Click Traps
  "IDE-001",
  "IDE-002",
  "IDE-003",
  "IDE-004",
  "IDE-005",
  "IDE-006",
  // Nhóm 2: AI Coding Agents & MCP Traps
  "AI-001",
  "AI-002",
  "AI-003",
  // Nhóm 3: Install, Build & Container Hooks
  "HOOK-001",
  "HOOK-002",
  "HOOK-003",
  "HOOK-004",
  "HOOK-005",
  // Nhóm 4: Obfuscation, Steganography & Invisible Code
  "OBF-001",
  "OBF-002",
  "OBF-003",
  "OBF-004",
  "OBF-005",
  // Nhóm 5: Data Exfiltration, Wallets & C2
  "EXFIL-001",
  "EXFIL-002",
  "EXFIL-003",
  "EXFIL-004",
  "EXFIL-005",
  // Nhóm 6: Supply Chain & Dependencies
  "DEP-001",
  "DEP-002",
  "DEP-003",
  // Nhóm 7: Disguised Binaries & Encrypted Archives
  "BIN-001",
  "BIN-002",
  // Nhóm 8: Repo Metadata & Fork Diff
  "META-001",
  "META-002",
  "META-003",
] as const;

export type RuleId = (typeof RULE_IDS)[number];

export type RiskSeverity = "critical" | "high" | "medium" | "low";

export type ScanLayer = 1 | 2 | 3;

export type AdjudicatorMode = "gemini-ai" | "deterministic-code";

export type ScreenName = "scanner" | "scanning" | "report" | "settings";

export type ReportTabName = "findings" | "tree" | "deps" | "sandbox";

export interface XRayBadge {
  label: string;
  tone: "critical" | "warning" | "info";
}

export interface CodeLine {
  num: number;
  text: string;
  highlight?: "critical" | "high" | "medium";
  xrayBadge?: XRayBadge;
}

export interface FindingDecodeInfo {
  decoded: string;
  reason: string;
  mode: AdjudicatorMode;
}

export interface Finding {
  id: string;
  ruleId: RuleId;
  severity: RiskSeverity;
  layer: ScanLayer;
  weight: number;
  title: string;
  file: string;
  line: number;
  column?: number;
  tag: string;
  code: CodeLine[];
  aiDecode: FindingDecodeInfo;
  isDeescalated?: boolean;
}

export interface FileTreeItem {
  name: string;
  status: "critical" | "high" | "medium" | "clean";
  badge: string;
  sizeBytes?: number;
}

export interface DependencyAuditItem {
  name: string;
  version: string;
  ecosystem?: "npm" | "PyPI" | "crates.io" | "Go" | "Maven" | "other";
  status: "critical" | "high" | "medium" | "clean";
  detail: string;
  osvId?: string;
}

export interface ReportKpis {
  counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  trust: string;
  deps: string;
  files: string;
}

export interface PurposeAnalysis {
  adjudicatorMode: AdjudicatorMode;
  modelLabel: string;
  claimed: string;
  actual: string;
  purposeMismatch: boolean;
  confidence: string;
}

export interface ScanTelemetry {
  totalFiles: number;
  scannedCodeFiles: number;
  scannedConfigAndDocFiles: number;
  binaryFiles: number;
  skippedLockOrMapFiles: number;
  totalLinesScanned: number;
  totalBytesRead: number;
  osvPackagesQueried: number;
  layer1Ms: number;
  layer2Ms: number;
  layer3Ms: number;
  totalMs: number;
  usedAiFallback: boolean;
  aiFallbackReason?: string;
}

export interface ScanReport {
  id: string;
  repo: string;
  repoUrl: string;
  branch: string;
  commit: string;
  primaryLanguage?: string;
  scannedAt: string;
  level: RiskSeverity;
  levelLabel: string;
  score: number;
  actionTitle: string;
  actionDesc: string;
  adjudicatorMode: AdjudicatorMode;
  kpis: ReportKpis;
  aiSummary: PurposeAnalysis;
  findings: Finding[];
  tree: FileTreeItem[];
  deps: DependencyAuditItem[];
  dockerCommand?: string;
  telemetry?: ScanTelemetry;
}

export interface ScanHistoryItem {
  id: string;
  repo: string;
  branch: string;
  level: RiskSeverity;
  score: number;
  summary: string;
  scannedAt: string;
  adjudicatorMode: AdjudicatorMode;
  report: ScanReport;
}

export interface ScanSettings {
  /** Master switch: bật/tắt sử dụng Model AI ở Lớp 3 */
  aiEnabled: boolean;
  geminiApiKey: string;
  geminiModel: string;
  customGeminiModel: string;
  githubToken: string;
  enableAutoRunHooks: boolean;
  enableOsvAndTyposquatting: boolean;
  enableForkDiff: boolean;
  entropyThreshold: number;
  sensitiveDomains: string;
}

/**
 * Zod Schema for unified Layer 3 Adjudication Output (used by both Gemini Neon & Deterministic Code Engine)
 */
export const AdjudicatedFindingSchema = z.object({
  findingId: z.string(),
  ruleId: z.string(),
  originalSeverity: z.enum(["critical", "high", "medium", "low"]),
  finalSeverity: z.enum(["critical", "high", "medium", "low"]),
  adjustedWeight: z.number().min(0).max(100),
  isFalsePositive: z.boolean(),
  decodedPayload: z.string(),
  explanationVi: z.string(),
});

export const Layer3AdjudicationSchema = z.object({
  adjudicatorMode: z.enum(["gemini-ai", "deterministic-code"]),
  claimedPurpose: z.string(),
  actualBehavior: z.string(),
  purposeMismatch: z.boolean(),
  confidenceLabel: z.string(),
  adjudicatedFindings: z.array(AdjudicatedFindingSchema),
});

export type Layer3AdjudicationResult = z.infer<typeof Layer3AdjudicationSchema>;

/**
 * Live Pipeline SSE / UI State Types
 */
export type LayerStatus = "pending" | "running" | "done" | "error";

export interface PipelineLogEntry {
  id: string;
  text: string;
  tone: "normal" | "info" | "success" | "warn" | "error";
}
