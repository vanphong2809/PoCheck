import path from "node:path";
import type { RawFinding, VirtualRepo } from "@/engine/types";

export type ProjectCapabilityProfile =
  | "STATIC_UI_FRONTEND"
  | "OFFLINE_CLI_TOOL"
  | "BOT_WEBHOOK_INTEGRATION"
  | "WEB_BACKEND_API"
  | "CRYPTO_WEB3"
  | "SECURITY_POC";

export interface PurposeMatchResult {
  profile: ProjectCapabilityProfile;
  claimedPurpose: string;
  actualBehavior: string;
  purposeMismatch: boolean;
  confidenceLabel: string;
}

/**
 * Strip badges, HTML tags, and noisy markdown formatting to get clean project description.
 */
function extractCleanReadmeSummary(readmeContent: string): string {
  const lines = readmeContent.split(/\r?\n/);
  const paragraphs: string[] = [];

  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    // Skip HTML comments, badges, images, horizontal rules, code fences
    if (
      line.startsWith("<!--") ||
      line.startsWith("![") ||
      line.startsWith("[![") ||
      line.startsWith("<img") ||
      line.startsWith("<p align") ||
      line.startsWith("</p>") ||
      line.startsWith("<div") ||
      line.startsWith("</div>") ||
      line.startsWith("```") ||
      /^[-*_]{3,}$/.test(line)
    ) {
      continue;
    }

    const cleaned = line
      .replace(/^#+\s*/, "")
      .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
      .replace(/<[^>]+>/g, "")
      .replace(/`([^`]+)`/g, "$1")
      .replace(/\*\*([^*]+)\*\*/g, "$1")
      .trim();

    if (cleaned.length >= 8) {
      paragraphs.push(cleaned);
    }
    if (paragraphs.length >= 2 || paragraphs.join(" ").length >= 220) {
      break;
    }
  }

  return paragraphs.join(" — ").slice(0, 260);
}

function extractManifestDescription(repo: VirtualRepo): { description: string; keywords: string[] } {
  const pkgFile = repo.files.find((f) => path.basename(f.path).toLowerCase() === "package.json");
  if (pkgFile?.content) {
    try {
      const pkg = JSON.parse(pkgFile.content) as { description?: unknown; keywords?: unknown };
      return {
        description: typeof pkg.description === "string" ? pkg.description.trim() : "",
        keywords: Array.isArray(pkg.keywords)
          ? pkg.keywords.filter((k): k is string => typeof k === "string")
          : [],
      };
    } catch {
      // ignore
    }
  }

  const pyProject = repo.files.find((f) => path.basename(f.path).toLowerCase() === "pyproject.toml");
  if (pyProject?.content) {
    const m = /description\s*=\s*["']([^"']+)["']/.exec(pyProject.content);
    if (m) return { description: m[1].trim(), keywords: [] };
  }

  const cargo = repo.files.find((f) => path.basename(f.path).toLowerCase() === "cargo.toml");
  if (cargo?.content) {
    const m = /description\s*=\s*["']([^"']+)["']/.exec(cargo.content);
    if (m) return { description: m[1].trim(), keywords: [] };
  }

  return { description: "", keywords: [] };
}

function classifyProjectProfile(
  combinedText: string,
  repo: VirtualRepo
): ProjectCapabilityProfile {
  const lower = combinedText.toLowerCase();

  if (/\b(discord\s*bot|telegram\s*bot|slack\s*bot|webhook\s*notifier|discord\.js|telegraf|python-telegram-bot)\b/.test(lower)) {
    return "BOT_WEBHOOK_INTEGRATION";
  }
  if (/\b(cve-202\d|exploit|poc|pentest|security\s*research|vulnerability\s*scanner|red\s*team)\b/.test(lower)) {
    return "SECURITY_POC";
  }
  if (/\b(solana|ethereum|web3|defi|smart\s*contract|solidity|wagmi|ethers\.js|metamask)\b/.test(lower)) {
    return "CRYPTO_WEB3";
  }
  if (/\b(offline|local-only|no\s*telemetry|cli\s*tool|command[- ]line|formatter|linter|converter|parser)\b/.test(lower)) {
    return "OFFLINE_CLI_TOOL";
  }
  if (/\b(ui\s*kit|component\s*library|landing\s*page|template|dashboard|tailwind|shadcn|css|theme|icons|portfolio)\b/.test(lower)) {
    return "STATIC_UI_FRONTEND";
  }
  if (/\b(api\s*server|backend|express|fastapi|django|nestjs|graphql|microservice|database)\b/.test(lower)) {
    return "WEB_BACKEND_API";
  }

  // Fallback by file structure
  const hasFrontend = repo.files.some((f) => /\.(tsx|jsx|vue|svelte|css|html)$/i.test(f.path));
  const hasServer = repo.files.some((f) => /(server|api|routes|controllers)\//i.test(f.path));
  if (hasFrontend && !hasServer) return "STATIC_UI_FRONTEND";
  if (hasServer) return "WEB_BACKEND_API";
  return "OFFLINE_CLI_TOOL";
}

/**
 * Deterministic "README vs. Reality" Purpose Matcher (AI-Off equivalent)
 */
export function matchRepoPurpose(
  repo: VirtualRepo,
  findings: RawFinding[]
): PurposeMatchResult {
  const readmeFile = repo.files.find((f) => /^readme(\.[a-z0-9]+)?$/i.test(path.basename(f.path)));
  const readmeSummary = readmeFile?.content ? extractCleanReadmeSummary(readmeFile.content) : "";
  const manifest = extractManifestDescription(repo);
  const metaDesc = repo.metadata.description?.trim() ?? "";

  const claimedPurpose =
    readmeSummary ||
    manifest.description ||
    metaDesc ||
    `Kho lưu trữ ${repo.metadata.fullName} (không có mô tả rõ ràng trong README.md).`;

  const combinedText = [
    claimedPurpose,
    manifest.description,
    manifest.keywords.join(" "),
    repo.metadata.topics.join(" "),
    repo.metadata.repo,
  ].join(" ");

  const profile = classifyProjectProfile(combinedText, repo);
  const activeFindings = findings.filter((f) => !f.isModifierOnly && f.weight > 0);
  const criticalOrHigh = activeFindings.filter(
    (f) => f.severity === "critical" || f.severity === "high"
  );

  // Hard contradiction triggers (always mismatch regardless of claimed profile)
  const hardContradictionRules = new Set([
    "IDE-001",
    "AI-001",
    "AI-002",
    "AI-003",
    "OBF-001",
    "OBF-002",
    "OBF-003",
    "EXFIL-001",
    "EXFIL-002",
    "EXFIL-004",
    "EXFIL-005",
    "DEP-001",
    "DEP-003",
    "BIN-001",
  ]);

  const hasHardContradiction = criticalOrHigh.some((f) => hardContradictionRules.has(f.ruleId));
  const hasWebhookOrC2 = criticalOrHigh.some((f) => f.ruleId === "EXFIL-003");
  const claimsOffline = /\b(offline|local-only|no\s*telemetry|pure\s*css|static\s*ui|client-only)\b/i.test(
    combinedText
  );
  const hasObfuscatedExec = criticalOrHigh.some(
    (f) => f.ruleId === "OBF-004" || f.ruleId === "OBF-005" || f.ruleId === "HOOK-001"
  );

  const purposeMismatch =
    hasHardContradiction ||
    (hasWebhookOrC2 && profile !== "BOT_WEBHOOK_INTEGRATION") ||
    (claimsOffline && (hasWebhookOrC2 || hasObfuscatedExec)) ||
    (hasObfuscatedExec && profile === "STATIC_UI_FRONTEND");

  if (purposeMismatch) {
    const topBehaviors = Array.from(
      new Set(criticalOrHigh.slice(0, 3).map((f) => `${f.tag} (${f.file})`))
    ).join("; ");
    const hasCritical = criticalOrHigh.some((f) => f.severity === "critical");
    return {
      profile,
      claimedPurpose,
      actualBehavior: `Mâu thuẫn nghiêm trọng với mô tả: phát hiện ${topBehaviors || "hành vi ẩn nguy hiểm"}.`,
      purposeMismatch: true,
      confidenceLabel: hasCritical
        ? "96% Mâu thuẫn hành vi (Rule Engine)"
        : "84% Nghi vấn cao (Rule Engine)",
    };
  }

  if (activeFindings.some((f) => f.severity === "medium")) {
    const medTags = Array.from(
      new Set(activeFindings.filter((f) => f.severity === "medium").map((f) => f.tag))
    ).join(", ");
    return {
      profile,
      claimedPurpose,
      actualBehavior: `Hành vi cơ bản khớp mô tả dự án (${profile}), nhưng có điểm cần xem nhanh: ${medTags}.`,
      purposeMismatch: false,
      confidenceLabel: "78% Cần lưu ý (Rule Engine)",
    };
  }

  return {
    profile,
    claimedPurpose,
    actualBehavior:
      "Mã nguồn minh bạch, hành vi khớp với mô tả dự án và không phát hiện bẫy tự chạy, mã hóa ẩn hay gửi trộm dữ liệu.",
    purposeMismatch: false,
    confidenceLabel: "98% Minh bạch & An toàn (Rule Engine)",
  };
}
