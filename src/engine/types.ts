import type {
  CodeLine,
  Finding,
  RiskSeverity,
  RuleId,
  ScanLayer,
  XRayBadge,
} from "@/types/scan";

export type BinaryMagicType =
  | "pe-windows"
  | "elf-linux"
  | "macho-macos"
  | "pyc-python"
  | "java-class"
  | "archive-zip"
  | "archive-7z"
  | "archive-rar"
  | "media-image"
  | "font"
  | "unknown-binary";

export interface VirtualFile {
  /** Normalized POSIX path relative to repo root, e.g. ".vscode/tasks.json" */
  path: string;
  sizeBytes: number;
  isBinary: boolean;
  /** Raw bytes (capped to safe limits for large binaries) */
  buffer: Buffer;
  /** Full-file SHA-256 hex digest (computed during streaming ingestion before sample truncation) */
  sha256?: string;
  /** UTF-8 decoded text content when !isBinary and size <= MAX_TEXT_FILE_BYTES */
  content?: string;
  magicType?: BinaryMagicType;
  isEncryptedArchive?: boolean;
  /** Marked true when repo is a fork and this file was added or modified vs upstream */
  isForkModified?: boolean;
}

export interface RepoMetadata {
  owner: string;
  repo: string;
  fullName: string;
  repoUrl: string;
  defaultBranch: string;
  branch: string;
  commitSha: string;
  primaryLanguage: string;
  stars: number;
  forksCount: number;
  openIssuesCount: number;
  isFork: boolean;
  parentFullName?: string;
  parentDefaultBranch?: string;
  forkModifiedFiles: string[];
  ownerCreatedAt?: string;
  ownerAccountAgeDays?: number;
  recentCommitCount?: number;
  description?: string;
  topics: string[];
}

export interface VirtualRepo {
  metadata: RepoMetadata;
  files: VirtualFile[];
  totalBytes: number;
  truncated: boolean;
  warnings: string[];
}

export interface RawFinding extends Finding {
  /**
   * True for metadata modifiers (META-002, META-003) that must NEVER
   * push a clean repo above CLEAN on their own.
   */
  isModifierOnly?: boolean;
  /**
   * True for hard physical malware traps (e.g. hidden folderOpen, GlassWorm Unicode,
   * MAL-* package) that Layer 3 AI cannot downgrade below HIGH.
   */
  isHardFloor?: boolean;
  /**
   * Optional referenced local script path (e.g. "scripts/bootstrap.js" from postinstall)
   * so Layer 2/3 prioritize scanning that target file.
   */
  referencedFile?: string;
}

export interface Layer1Result {
  findings: RawFinding[];
  priorityFiles: string[];
  autoRunFiles: Map<string, { status: "critical" | "high" | "medium"; badge: string }>;
}

/**
 * Safely extract surrounding lines from file content for the Code Inspector UI.
 */
export function buildCodeSnippet(
  content: string,
  targetLine: number,
  highlight?: "critical" | "high" | "medium",
  xrayBadge?: XRayBadge,
  radius = 3
): CodeLine[] {
  const allLines = content.split(/\r?\n/);
  const clampedTarget = Math.max(1, Math.min(targetLine, allLines.length));
  const start = Math.max(1, clampedTarget - radius);
  const end = Math.min(allLines.length, clampedTarget + radius);

  const result: CodeLine[] = [];
  for (let lineNum = start; lineNum <= end; lineNum++) {
    const rawLine = allLines[lineNum - 1] ?? "";
    const isTarget = lineNum === clampedTarget;
    const displayLine =
      rawLine.length > 260 ? `${rawLine.slice(0, 220)} ... [truncated ${rawLine.length} chars]` : rawLine;

    result.push({
      num: lineNum,
      text: displayLine,
      highlight: isTarget ? highlight : undefined,
      xrayBadge: isTarget ? xrayBadge : undefined,
    });
  }
  return result;
}

/**
 * Locate the repository's primary root README (e.g. `README.md`), avoiding nested vendor/library
 * README files (such as `.resources/nix/lib/Image/ExifTool/README`) that sort earlier in ASCII order.
 */
export function findPrimaryReadmeFile(repo: VirtualRepo): VirtualFile | undefined {
  const rootMd = repo.files.find(
    (f) => !f.path.includes("/") && /^readme\.(?:md|mdx|markdown)$/i.test(f.path)
  );
  if (rootMd) return rootMd;

  const rootAny = repo.files.find(
    (f) => !f.path.includes("/") && /^readme(?:\.[a-z0-9_-]+)?$/i.test(f.path)
  );
  if (rootAny) return rootAny;

  const candidates = repo.files.filter((f) => {
    const base = f.path.split("/").pop() ?? "";
    return /^readme(?:\.[a-z0-9_-]+)?$/i.test(base);
  });
  if (candidates.length === 0) return undefined;

  return [...candidates].sort((a, b) => {
    const aVendor = /(?:^|\/)(?:\.|vendor|third_party|node_modules|lib)\b/i.test(a.path) ? 1 : 0;
    const bVendor = /(?:^|\/)(?:\.|vendor|third_party|node_modules|lib)\b/i.test(b.path) ? 1 : 0;
    if (aVendor !== bVendor) return aVendor - bVendor;

    const aDepth = a.path.split("/").length;
    const bDepth = b.path.split("/").length;
    if (aDepth !== bDepth) return aDepth - bDepth;

    const aMd = /\.md$/i.test(a.path) ? 0 : 1;
    const bMd = /\.md$/i.test(b.path) ? 0 : 1;
    return aMd - bMd;
  })[0];
}

/**
 * Find the 1-based line number of a character index in text.
 */
export function getLineNumberAtIndex(content: string, charIndex: number): number {
  if (charIndex <= 0) return 1;
  let line = 1;
  const limit = Math.min(charIndex, content.length);
  for (let i = 0; i < limit; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

let findingCounter = 0;

export function createRawFinding(params: {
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
  decoded: string;
  reason: string;
  isModifierOnly?: boolean;
  isHardFloor?: boolean;
  referencedFile?: string;
}): RawFinding {
  findingCounter += 1;
  return {
    id: `${params.ruleId.toLowerCase()}-${findingCounter}`,
    ruleId: params.ruleId,
    severity: params.severity,
    layer: params.layer,
    weight: params.weight,
    title: params.title,
    file: params.file,
    line: params.line,
    column: params.column,
    tag: params.tag,
    code: params.code,
    aiDecode: {
      decoded: params.decoded,
      reason: params.reason,
      mode: "deterministic-code",
    },
    isModifierOnly: params.isModifierOnly,
    isHardFloor: params.isHardFloor,
    referencedFile: params.referencedFile,
  };
}
