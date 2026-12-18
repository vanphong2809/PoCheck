import path from "node:path";
import { getActiveModelLabel } from "@/config/defaultRulesConfig";
import {
  fetchGitHubMetadata,
  parseGitHubUrl,
} from "@/engine/ingestion/githubMetadata";
import { fetchGitHubRepoInMemory } from "@/engine/ingestion/githubTarball";
import { runLayer1Scan } from "@/engine/layer1";
import { runLayer2Scan } from "@/engine/layer2";
import {
  runDependencyAudit,
  type DependencyAuditOptions,
} from "@/engine/layer2/dependencyAudit";
import {
  IGNORED_LOCKFILE_BASENAMES,
  isScannableCodeOrScript,
} from "@/engine/layer2/scannableFiles";
import { adjudicateFindings } from "@/engine/layer3/adjudicator";
import type { GeminiAdjudicationOptions } from "@/engine/layer3/geminiAdjudicator";
import { computeRiskScore } from "@/engine/scoring/riskScorer";
import type { RawFinding, VirtualRepo } from "@/engine/types";
import type {
  FileTreeItem,
  Finding,
  LayerStatus,
  PipelineLogEntry,
  ScanReport,
  ScanSettings,
  ScanTelemetry,
} from "@/types/scan";

export type ScanStreamEvent =
  | { type: "meta"; repoTitle: string; branch: string }
  | { type: "layer"; layer: 1 | 2 | 3; status: LayerStatus }
  | { type: "progress"; progress: number }
  | { type: "log"; text: string; tone: PipelineLogEntry["tone"] }
  | { type: "report"; report: ScanReport }
  | { type: "error"; message: string };

export interface OrchestratorOptions {
  onEvent?: (event: ScanStreamEvent) => void;
  dependencyOptions?: DependencyAuditOptions;
  geminiOptions?: GeminiAdjudicationOptions;
}

const TREE_SEVERITY_RANK: Record<FileTreeItem["status"], number> = {
  critical: 4,
  high: 3,
  medium: 2,
  clean: 1,
};

/**
 * Build a language-aware isolated Docker Sandbox command for safe inspection.
 */
export function buildDockerSandboxCommand(repo: VirtualRepo): string {
  const lang = (repo.metadata.primaryLanguage || "").toLowerCase();
  const hasPkgJson = repo.files.some((f) => f.path === "package.json");
  const hasPy = repo.files.some(
    (f) => f.path === "requirements.txt" || f.path === "pyproject.toml" || f.path === "setup.py"
  );
  const hasCargo = repo.files.some((f) => f.path === "Cargo.toml");
  const hasGo = repo.files.some((f) => f.path === "go.mod");

  let image = "alpine:3.20";
  let shell = "/bin/sh";
  let installHint = "# Mở shell đọc code an toàn (mạng đã bị cắt hoàn toàn)";

  if (lang.includes("typescript") || lang.includes("javascript") || hasPkgJson) {
    image = "node:22-alpine";
    installHint = "# Nếu cần test Node: npm install --ignore-scripts (sau khi tự bật mạng tạm nếu tin cậy)";
  } else if (lang.includes("python") || hasPy) {
    image = "python:3.12-slim";
    shell = "/bin/bash";
    installHint = "# Tuyệt đối không chạy pip install trên máy chính trước khi kiểm tra setup.py";
  } else if (lang.includes("rust") || hasCargo) {
    image = "rust:1-alpine";
    installHint = "# Kiểm tra kỹ build.rs trước khi chạy cargo check/build";
  } else if (lang.includes("go") || hasGo) {
    image = "golang:1.23-alpine";
    installHint = "# Không chạy go generate tự động từ repo chưa xác minh";
  }

  const isLocalArchive = repo.metadata.repoUrl.startsWith("local://");
  const archiveName = repo.metadata.repoUrl.replace(/^local:\/\//, "");
  const extractStep = isLocalArchive
    ? archiveName.toLowerCase().endsWith(".zip")
      ? `TMP_DIR=$(mktemp -d) && unzip -q "./${archiveName}" -d "$TMP_DIR"`
      : `TMP_DIR=$(mktemp -d) && tar -xzf "./${archiveName}" -C "$TMP_DIR"`
    : `TMP_DIR=$(mktemp -d) && curl -sSL "${repo.metadata.repoUrl}/archive/${repo.metadata.branch}.tar.gz" | tar -xz -C "$TMP_DIR" --strip-components=1`;

  return [
    `# 1. Giải nén bản sao tạm & gỡ sạch mọi bẫy tự chạy (.vscode, .cursor, .git/hooks, .git/config)`,
    extractStep,
    `rm -rf "$TMP_DIR/.vscode" "$TMP_DIR/.cursor" "$TMP_DIR/.git/hooks" "$TMP_DIR/.git/config" "$TMP_DIR/.envrc"`,
    ``,
    `# 2. Chạy trong Docker Sandbox cô lập tuyệt đối (No Network, Read-Only, Drop All Caps)`,
    `docker run --rm -it \\`,
    `  --network none \\`,
    `  --read-only \\`,
    `  --tmpfs /tmp:rw,noexec,nosuid \\`,
    `  --cap-drop=ALL \\`,
    `  --security-opt=no-new-privileges:true \\`,
    `  --memory=512m --cpus=1.0 --pids-limit=128 \\`,
    `  -v "$TMP_DIR:/workspace:ro" -w /workspace \\`,
    `  ${image} ${shell}`,
    installHint,
  ].join("\n");
}

function buildFileTreeItems(
  repo: VirtualRepo,
  findings: Array<Pick<Finding, "file" | "severity" | "tag">>
): FileTreeItem[] {
  const statusByPath = new Map<string, { status: FileTreeItem["status"]; badge: string }>();

  for (const f of findings) {
    if (!f.file || f.file === "GitHub Metadata" || f.file.startsWith("github://")) continue;
    const status: FileTreeItem["status"] =
      f.severity === "critical" || f.severity === "high" || f.severity === "medium"
        ? f.severity
        : "clean";
    const existing = statusByPath.get(f.file);
    if (!existing || TREE_SEVERITY_RANK[status] > TREE_SEVERITY_RANK[existing.status]) {
      statusByPath.set(f.file, { status, badge: f.tag });
    }
  }

  // Sort suspicious files first, then fork-modified, then root files (cap at 120 items for crisp UI)
  return [...repo.files]
    .map((file): FileTreeItem => {
      const flagged = statusByPath.get(file.path);
      if (flagged) {
        return {
          name: file.path,
          status: flagged.status,
          badge: flagged.badge,
          sizeBytes: file.sizeBytes,
        };
      }
      return {
        name: file.path,
        status: "clean",
        badge: file.isForkModified ? "Fork Diff (Sạch)" : file.isBinary ? "Binary hợp lệ" : "An toàn",
        sizeBytes: file.sizeBytes,
      };
    })
    .sort((a, b) => {
      const rankDiff = TREE_SEVERITY_RANK[b.status] - TREE_SEVERITY_RANK[a.status];
      if (rankDiff !== 0) return rankDiff;
      return a.name.localeCompare(b.name);
    })
    .slice(0, 120);
}

/**
 * Execute the full 3-Layer Zero-Clone Audit Pipeline on an in-memory VirtualRepo.
 * Works identically for GitHub URL scans, local archive uploads, and benchmark tests.
 */
export async function runScanOnVirtualRepo(
  repo: VirtualRepo,
  settings: ScanSettings,
  options: OrchestratorOptions = {}
): Promise<ScanReport> {
  const emit = options.onEvent ?? (() => {});
  const tPipelineStart = performance.now();

  // Compute exact file & line coverage metrics across VirtualRepo
  let scannedCodeFiles = 0;
  let scannedConfigAndDocFiles = 0;
  let binaryFiles = 0;
  let skippedLockOrMapFiles = 0;
  let totalLinesScanned = 0;

  for (const f of repo.files) {
    if (f.isBinary) {
      binaryFiles++;
      continue;
    }
    const lowerBase = path.basename(f.path).toLowerCase();
    if (IGNORED_LOCKFILE_BASENAMES.has(lowerBase) || f.path.toLowerCase().endsWith(".map")) {
      skippedLockOrMapFiles++;
      // Note: lockfiles are still audited by dependencyAudit for Tarball Hijack!
      continue;
    }
    if (f.content) {
      let lineCount = 1;
      for (let i = 0; i < f.content.length; i++) {
        if (f.content.charCodeAt(i) === 10) lineCount++;
      }
      totalLinesScanned += lineCount;
    }
    if (isScannableCodeOrScript(f)) {
      scannedCodeFiles++;
    } else {
      scannedConfigAndDocFiles++;
    }
  }

  // ------------------------------------------------------------------
  // LAYER 1: Metadata, Binaries, IDE Traps, AI Agent/MCP, Lifecycle Hooks
  // ------------------------------------------------------------------
  const tL1Start = performance.now();
  emit({ type: "layer", layer: 1, status: "running" });
  emit({ type: "progress", progress: 22 });
  emit({
    type: "log",
    text: `[L1] Quét ${repo.files.length} tệp trong RAM (${(repo.totalBytes / 1024).toFixed(1)} KB): kiểm tra IDE hooks, MCPoison, Dockerfile/Makefile, Binary Magic Bytes & Fork Diff...`,
    tone: "normal",
  });

  const layer1 = runLayer1Scan(repo, settings);
  const layer1Ms = Math.max(1, Math.round(performance.now() - tL1Start));
  emit({ type: "layer", layer: 1, status: "done" });
  emit({ type: "progress", progress: 38 });
  emit({
    type: "log",
    text: `[L1] Hoàn tất Lớp 1 (${layer1Ms} ms) -> Ghi nhận ${layer1.findings.length} tín hiệu (ưu tiên ${layer1.priorityFiles.length} tệp điểm nóng).`,
    tone: layer1.findings.some((f) => f.severity === "critical") ? "warn" : "normal",
  });

  // ------------------------------------------------------------------
  // LAYER 2: Unicode Stego, Entropy/SVG, Behavioral Triads & OSV/Supply Chain
  // ------------------------------------------------------------------
  const tL2Start = performance.now();
  emit({ type: "layer", layer: 2, status: "running" });
  emit({ type: "progress", progress: 52 });
  emit({
    type: "log",
    text: `[L2] Quét thực tế ${scannedCodeFiles} tệp code/script + ${scannedConfigAndDocFiles} tệp cấu hình (${totalLinesScanned.toLocaleString("en-US")} dòng) tìm Unicode ẩn, Entropy (>= ${settings.entropyThreshold.toFixed(1)}) & Tam giác hành vi...`,
    tone: "normal",
  });

  const layer2CodeFindings = runLayer2Scan(repo, settings, layer1.priorityFiles);

  emit({ type: "progress", progress: 66 });
  emit({
    type: "log",
    text: settings.enableOsvAndTyposquatting
      ? "[L2] Kiểm tra 100% thư viện qua OSV.dev Batch API (phân trang), Typosquatting & Lockfile Hijack (npm/yarn/pnpm/Poetry)..."
      : "[L2] Bỏ qua tra cứu mạng OSV.dev theo cấu hình (chỉ kiểm tra Typosquatting & Lockfile cục bộ)...",
    tone: "normal",
  });

  const depAudit = await runDependencyAudit(repo, {
    enableOsvNetwork: settings.enableOsvAndTyposquatting,
    ...options.dependencyOptions,
  });

  if (depAudit.osvFailed) {
    emit({
      type: "log",
      text: "[L2] Cảnh báo: Không kết nối được toàn bộ batch OSV.dev (đã đánh dấu rõ các gói chưa xác minh trên báo cáo).",
      tone: "warn",
    });
  }

  const allRawFindings: RawFinding[] = [
    ...layer1.findings,
    ...layer2CodeFindings,
    ...depAudit.findings,
  ];

  const layer2Ms = Math.max(1, Math.round(performance.now() - tL2Start));
  emit({ type: "layer", layer: 2, status: "done" });
  emit({ type: "progress", progress: 76 });
  emit({
    type: "log",
    text: `[L2] Hoàn tất Lớp 2 (${layer2Ms} ms) -> Tổng ${allRawFindings.length} nghi vấn sơ bộ & đã xác minh OSV ${depAudit.osvQueriedCount}/${depAudit.deps.length} gói.`,
    tone: "normal",
  });

  // ------------------------------------------------------------------
  // LAYER 3: Dual-Mode Adjudication ([L3-GEMINI] vs [L3-CODE])
  // ------------------------------------------------------------------
  const tL3Start = performance.now();
  emit({ type: "layer", layer: 3, status: "running" });
  emit({ type: "progress", progress: 84 });

  if (settings.aiEnabled) {
    emit({
      type: "log",
      text: `[L3-GEMINI] Cắt lát tối đa 8 điểm nóng + README (< 18k tokens) gửi tới ${getActiveModelLabel(settings)} để giải mã & thẩm định...`,
      tone: "info",
    });
  } else {
    emit({
      type: "log",
      text: "[L3-CODE] AI đang tắt -> Chạy DeterministicDecoder (Base64/Hex/Zlib/Unicode) + Ma trận README vs. Reality + Hạ bậc tĩnh (0 token)...",
      tone: "info",
    });
  }

  const dispatch = await adjudicateFindings(
    repo,
    allRawFindings,
    settings,
    options.geminiOptions
  );
  const layer3Ms = Math.max(1, Math.round(performance.now() - tL3Start));

  if (dispatch.usedFallback) {
    emit({
      type: "log",
      text: `[L3-CODE] Không gọi được Gemini AI (${dispatch.fallbackReason}) -> Tự động chuyển tiếp sang Deterministic Code Engine (${layer3Ms} ms)!`,
      tone: "warn",
    });
  } else if (dispatch.adjudication.adjudicatorMode === "gemini-ai") {
    emit({
      type: "log",
      text: `[L3-GEMINI] Thẩm định AI thành công với ${dispatch.modelLabel} (${layer3Ms} ms)${
        dispatch.extraRawFindings && dispatch.extraRawFindings.length > 0
          ? ` • Phát hiện thêm ${dispatch.extraRawFindings.length} nghi vấn chiều sâu từ code!`
          : ""
      }`,
      tone: "success",
    });
  }

  emit({ type: "layer", layer: 3, status: "done" });
  emit({ type: "progress", progress: 95 });

  // ------------------------------------------------------------------
  // SCORING & REPORT ASSEMBLY
  // ------------------------------------------------------------------
  const combinedRawFindings: RawFinding[] = [
    ...allRawFindings,
    ...(dispatch.extraRawFindings ?? []),
  ];
  const scored = computeRiskScore(combinedRawFindings, dispatch.adjudication);
  const tree = buildFileTreeItems(repo, scored.findings);
  const suspiciousFilesCount = tree.filter((t) => t.status !== "clean").length;

  const isLocalUpload =
    repo.metadata.owner === "local-upload" || repo.metadata.repoUrl.startsWith("local://");
  const trustParts: string[] = [];
  if (isLocalUpload) {
    const sizeLabel =
      repo.totalBytes >= 1024 * 1024
        ? `${(repo.totalBytes / (1024 * 1024)).toFixed(2)} MB`
        : `${(repo.totalBytes / 1024).toFixed(1)} KB`;
    trustParts.push(`Project nén cục bộ (${sizeLabel} RAM)`);
    if (repo.metadata.primaryLanguage && repo.metadata.primaryLanguage !== "Unknown") {
      trustParts.push(repo.metadata.primaryLanguage);
    }
  } else {
    if (typeof repo.metadata.ownerAccountAgeDays === "number") {
      trustParts.push(`Tài khoản ${repo.metadata.ownerAccountAgeDays} ngày`);
    }
    if (typeof repo.metadata.recentCommitCount === "number") {
      trustParts.push(`${repo.metadata.recentCommitCount} commits`);
    } else {
      trustParts.push(`${repo.metadata.stars} ★`);
    }
    if (repo.metadata.isFork) {
      trustParts.push(`Fork (${repo.metadata.forkModifiedFiles.length} file sửa)`);
    }
  }

  const riskyDepsCount = depAudit.deps.filter((d) => d.status !== "clean").length;
  const totalMs = Math.max(1, Math.round(performance.now() - tPipelineStart));

  const telemetry: ScanTelemetry = {
    totalFiles: repo.files.length,
    scannedCodeFiles,
    scannedConfigAndDocFiles,
    binaryFiles,
    skippedLockOrMapFiles,
    totalLinesScanned,
    totalBytesRead: repo.totalBytes,
    osvPackagesQueried: depAudit.osvQueriedCount,
    layer1Ms,
    layer2Ms,
    layer3Ms,
    totalMs,
    usedAiFallback: dispatch.usedFallback,
    aiFallbackReason: dispatch.fallbackReason,
  };

  let depsKpiLabel = "Không có manifest";
  if (riskyDepsCount > 0) {
    depsKpiLabel = `${riskyDepsCount} rủi ro / ${depAudit.deps.length} gói`;
  } else if (depAudit.deps.length > 0) {
    if (!settings.enableOsvAndTyposquatting) {
      depsKpiLabel = `${depAudit.deps.length} gói (tắt OSV mạng)`;
    } else if (depAudit.osvFailed) {
      depsKpiLabel = `${depAudit.osvQueriedCount}/${depAudit.deps.length} đã tra OSV`;
    } else {
      depsKpiLabel = `${depAudit.osvQueriedCount} gói sạch (OSV)`;
    }
  }

  const report: ScanReport = {
    id: `scan-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    repo: repo.metadata.fullName,
    repoUrl: repo.metadata.repoUrl,
    branch: repo.metadata.branch,
    commit: repo.metadata.commitSha.slice(0, 7) || "HEAD",
    primaryLanguage: repo.metadata.primaryLanguage || "Unknown",
    scannedAt: new Date().toISOString(),
    level: scored.level,
    levelLabel: scored.levelLabel,
    score: scored.score,
    actionTitle: scored.actionTitle,
    actionDesc: scored.actionDesc,
    adjudicatorMode: dispatch.adjudication.adjudicatorMode,
    kpis: {
      counts: scored.counts,
      trust: trustParts.join(" • ") || "GitHub Archive",
      deps: depsKpiLabel,
      files: `${suspiciousFilesCount} nghi vấn / ${repo.files.length} file`,
    },
    aiSummary: {
      adjudicatorMode: dispatch.adjudication.adjudicatorMode,
      modelLabel: dispatch.modelLabel,
      claimed: dispatch.adjudication.claimedPurpose,
      actual: dispatch.adjudication.actualBehavior,
      purposeMismatch: dispatch.adjudication.purposeMismatch,
      confidence: dispatch.adjudication.confidenceLabel,
    },
    findings: scored.findings,
    tree,
    deps: depAudit.deps,
    dockerCommand: buildDockerSandboxCommand(repo),
    telemetry,
  };

  emit({ type: "progress", progress: 100 });
  emit({
    type: "log",
    text: `[DONE] Đã quét ${totalLinesScanned.toLocaleString("en-US")} dòng trên ${repo.files.length} tệp trong ${totalMs} ms -> Điểm: ${report.score}/100 (${report.levelLabel}).`,
    tone: "success",
  });
  emit({ type: "report", report });

  return report;
}

/**
 * Full End-to-End GitHub Repository Zero-Clone Scanner
 */
export async function scanGitHubRepository(
  repoUrl: string,
  branchOverride: string | undefined,
  settings: ScanSettings,
  options: OrchestratorOptions = {}
): Promise<ScanReport> {
  const emit = options.onEvent ?? (() => {});
  const target = parseGitHubUrl(repoUrl, branchOverride);

  emit({
    type: "meta",
    repoTitle: `${target.owner}/${target.repo}`,
    branch: target.branch || "default",
  });
  emit({ type: "layer", layer: 1, status: "running" });
  emit({ type: "progress", progress: 8 });
  emit({
    type: "log",
    text: `[L1] Kết nối GitHub API -> Lấy metadata & trạng thái Fork cho ${target.owner}/${target.repo}...`,
    tone: "normal",
  });

  const metadata = await fetchGitHubMetadata(target, {
    githubToken: settings.githubToken,
    enableForkDiff: settings.enableForkDiff,
  });

  emit({ type: "meta", repoTitle: metadata.fullName, branch: metadata.branch });
  emit({ type: "progress", progress: 15 });
  emit({
    type: "log",
    text: `[L1] Tải gói ${metadata.fullName}@${metadata.branch}.tar.gz trực tiếp vào RAM (Zero-Clone, 0 byte ghi ổ cứng)...`,
    tone: "normal",
  });

  const virtualRepo = await fetchGitHubRepoInMemory(metadata, settings.githubToken);

  if (virtualRepo.warnings.length > 0) {
    emit({
      type: "log",
      text: `[L1] Cảnh báo giải nén RAM: ${virtualRepo.warnings[0]}`,
      tone: "warn",
    });
  }

  return runScanOnVirtualRepo(virtualRepo, settings, options);
}
