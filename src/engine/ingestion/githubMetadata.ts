import { LURE_TOPIC_PATTERNS } from "@/config/allowlists";
import {
  createRawFinding,
  type RawFinding,
  type RepoMetadata,
  type VirtualRepo,
} from "@/engine/types";

export interface ParsedGitHubTarget {
  owner: string;
  repo: string;
  branch?: string;
  repoUrl: string;
}

/**
 * Parse GitHub URLs in multiple formats:
 * - https://github.com/owner/repo
 * - https://github.com/owner/repo.git
 * - https://github.com/owner/repo/tree/branch-name
 * - owner/repo
 */
export function parseGitHubUrl(
  rawInput: string,
  branchOverride?: string
): ParsedGitHubTarget {
  const cleaned = rawInput.trim().replace(/\/+$/, "");
  if (!cleaned) {
    throw new Error("Đường dẫn GitHub repository không được để trống.");
  }

  // Short form "owner/repo"
  const shortMatch = /^([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+)$/.exec(cleaned);
  if (shortMatch) {
    const owner = shortMatch[1];
    const repo = shortMatch[2].replace(/\.git$/i, "");
    return {
      owner,
      repo,
      branch: branchOverride?.trim() || undefined,
      repoUrl: `https://github.com/${owner}/${repo}`,
    };
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(cleaned.startsWith("http") ? cleaned : `https://${cleaned}`);
  } catch {
    throw new Error("URL GitHub không hợp lệ. Ví dụ đúng: https://github.com/owner/repo");
  }

  const host = parsedUrl.hostname.toLowerCase();
  if (host !== "github.com" && host !== "www.github.com") {
    throw new Error(`Hiện tại chế độ Zero-Clone hỗ trợ github.com (không hỗ trợ host "${host}").`);
  }

  const segments = parsedUrl.pathname.split("/").filter(Boolean);
  if (segments.length < 2) {
    throw new Error("URL thiếu tên chủ sở hữu hoặc tên repository (owner/repo).");
  }

  const owner = segments[0];
  const repo = segments[1].replace(/\.git$/i, "");
  let urlBranch: string | undefined;

  if (segments[2] === "tree" && segments[3]) {
    urlBranch = segments.slice(3).join("/");
  }

  return {
    owner,
    repo,
    branch: branchOverride?.trim() || urlBranch || undefined,
    repoUrl: `https://github.com/${owner}/${repo}`,
  };
}

function buildGitHubHeaders(githubToken?: string): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "PoCheck-ZeroClone-Auditor/1.0",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (githubToken?.trim()) {
    headers.Authorization = `Bearer ${githubToken.trim()}`;
  }
  return headers;
}

async function fetchJsonSafe<T>(url: string, headers: Record<string, string>): Promise<{
  ok: boolean;
  status: number;
  data?: T;
  linkHeader?: string | null;
  rateLimited?: boolean;
  linkHeader?: string;
}> {
  const res = await fetch(url, { headers, cache: "no-store" });
  const remaining = res.headers.get("x-ratelimit-remaining");
  const linkHeader = res.headers.get("link");
  if (res.status === 403 && remaining === "0") {
    return { ok: false, status: res.status, linkHeader, rateLimited: true };
  }
  if (!res.ok) {
    return { ok: false, status: res.status, linkHeader };
  }
  const data = (await res.json()) as T;
<<<<<<< HEAD
  return { ok: true, status: res.status, data, linkHeader };
}

/**
 * Extract exact total commit count from GitHub's `per_page=1` pagination `Link` header:
 * `<https://api.github.com/repositories/.../commits?sha=main&per_page=1&page=549>; rel="last"`
 */
export function parseTotalCountFromLinkHeader(
  linkHeader: string | null | undefined,
  fallbackCount: number
): number {
  if (!linkHeader) return fallbackCount;
  const lastMatch = /[?&]page=(\d+)[^>]*>;\s*rel="last"/i.exec(linkHeader);
  if (lastMatch) {
    const parsed = Number.parseInt(lastMatch[1], 10);
    if (Number.isFinite(parsed) && parsed > fallbackCount) {
      return parsed;
    }
  }
  return fallbackCount;
=======
  return {
    ok: true,
    status: res.status,
    data,
    linkHeader: res.headers.get("link") ?? undefined,
  };
}

/**
 * Parse total item count from GitHub pagination `Link` header when called with `per_page=1`.
 * Example: `<https://api.github.com/repositories/1/commits?sha=main&per_page=1&page=482>; rel="last"` -> 482
 */
export function parseTotalCountFromLinkHeader(
  linkHeader: string | undefined,
  firstPageLength: number
): number {
  if (linkHeader) {
    const lastMatch = /[?&]page=(\d+)[^>]*>;\s*rel="last"/i.exec(linkHeader);
    if (lastMatch) {
      const parsed = Number.parseInt(lastMatch[1], 10);
      if (Number.isFinite(parsed) && parsed > 0) {
        return parsed;
      }
    }
  }
  return firstPageLength;
>>>>>>> 293370d (update)
}

interface GitHubRepoApiResponse {
  full_name: string;
  html_url: string;
  default_branch: string;
  language: string | null;
  stargazers_count: number;
  forks_count: number;
  open_issues_count: number;
  fork: boolean;
  description: string | null;
  topics?: string[];
  parent?: {
    full_name: string;
    default_branch: string;
  };
}

interface GitHubUserApiResponse {
  created_at?: string;
}

interface GitHubCommitApiResponse {
  sha: string;
}

interface GitHubCompareApiResponse {
  files?: Array<{ filename: string; status: string }>;
}

/**
 * Fetch repository trust metadata, latest commit SHA, and Fork Diff modified files.
 */
export async function fetchGitHubMetadata(
  target: ParsedGitHubTarget,
  options: { githubToken?: string; enableForkDiff?: boolean } = {}
): Promise<RepoMetadata> {
  const headers = buildGitHubHeaders(options.githubToken);
  const repoRes = await fetchJsonSafe<GitHubRepoApiResponse>(
    `https://api.github.com/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}`,
    headers
  );

  if (repoRes.rateLimited) {
    throw new Error(
      "GitHub API đã hết hạn mức (60 lượt/giờ không token). Vui lòng thêm GitHub Personal Access Token trong mục Cấu hình."
    );
  }
  if (!repoRes.ok || !repoRes.data) {
    if (repoRes.status === 404) {
      throw new Error(
        `Không tìm thấy repository "${target.owner}/${target.repo}" (hoặc đây là repo private cần GitHub Token).`
      );
    }
    throw new Error(`Không thể truy vấn GitHub API (HTTP ${repoRes.status}).`);
  }

  const repoData = repoRes.data;
  const branch = target.branch || repoData.default_branch || "main";

  // Parallel fetch owner account age + exact total commit count (via per_page=1 + Link header) + optional Fork Diff
  const [userRes, commitsRes, compareRes] = await Promise.all([
    fetchJsonSafe<GitHubUserApiResponse>(
      `https://api.github.com/users/${encodeURIComponent(target.owner)}`,
      headers
    ),
    fetchJsonSafe<GitHubCommitApiResponse[]>(
      `https://api.github.com/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}/commits?sha=${encodeURIComponent(branch)}&per_page=1`,
      headers
    ),
    repoData.fork && options.enableForkDiff && repoData.parent
      ? fetchJsonSafe<GitHubCompareApiResponse>(
          `https://api.github.com/repos/${repoData.parent.full_name}/compare/${encodeURIComponent(
            repoData.parent.default_branch
          )}...${encodeURIComponent(target.owner)}:${encodeURIComponent(branch)}`,
          headers
        )
      : Promise.resolve({ ok: false, status: 0, data: undefined, linkHeader: undefined }),
  ]);

  let ownerAccountAgeDays: number | undefined;
  if (userRes.ok && userRes.data?.created_at) {
    const createdMs = Date.parse(userRes.data.created_at);
    if (!Number.isNaN(createdMs)) {
      ownerAccountAgeDays = Math.max(
        0,
        Math.floor((Date.now() - createdMs) / (1000 * 60 * 60 * 24))
      );
    }
  }

  const commits = commitsRes.ok && Array.isArray(commitsRes.data) ? commitsRes.data : [];
  const commitSha = commits[0]?.sha ? commits[0].sha.slice(0, 7) : "HEAD";
  const totalCommitCount = commitsRes.ok
    ? parseTotalCountFromLinkHeader(commitsRes.linkHeader, commits.length)
    : undefined;

  const forkModifiedFiles =
    compareRes.ok && Array.isArray(compareRes.data?.files)
      ? compareRes.data.files.map((f) => f.filename)
      : [];

  return {
    owner: target.owner,
    repo: target.repo,
    fullName: repoData.full_name || `${target.owner}/${target.repo}`,
    repoUrl: repoData.html_url || target.repoUrl,
    defaultBranch: repoData.default_branch || "main",
    branch,
    commitSha,
    primaryLanguage: repoData.language || "Multi-language",
    stars: repoData.stargazers_count ?? 0,
    forksCount: repoData.forks_count ?? 0,
    openIssuesCount: repoData.open_issues_count ?? 0,
    isFork: Boolean(repoData.fork),
    parentFullName: repoData.parent?.full_name,
    parentDefaultBranch: repoData.parent?.default_branch,
    forkModifiedFiles,
    ownerCreatedAt: userRes.data?.created_at,
    ownerAccountAgeDays,
    recentCommitCount: totalCommitCount,
    description: repoData.description || undefined,
    topics: Array.isArray(repoData.topics) ? repoData.topics : [],
  };
}

/**
 * Layer 1 Metadata & Reputation Scanner (META-001, META-002, META-003)
 */
export function scanRepoMetadata(repo: VirtualRepo): RawFinding[] {
  const findings: RawFinding[] = [];
  const meta = repo.metadata;

  // META-001: Suspicious Fork Diff Injection
  if (meta.isFork && meta.forkModifiedFiles.length > 0) {
    const sensitiveForkFiles = meta.forkModifiedFiles.filter((filePath) => {
      const lower = filePath.toLowerCase();
      return (
        lower.startsWith(".vscode/") ||
        lower.startsWith(".cursor/") ||
        lower === "package.json" ||
        lower === "setup.py" ||
        lower === "build.rs" ||
        lower.endsWith(".min.js") ||
        lower.endsWith(".sh") ||
        lower.endsWith(".ps1") ||
        lower.endsWith(".bat")
      );
    });

    if (sensitiveForkFiles.length > 0) {
      findings.push(
        createRawFinding({
          ruleId: "META-001",
          severity: "medium",
          layer: 1,
          weight: 35,
          title: `Bản Fork chỉnh sửa ${sensitiveForkFiles.length} tệp cấu hình/script nhạy cảm so với repo gốc`,
          file: sensitiveForkFiles[0],
          line: 1,
          tag: "Fork Diff Anomaly",
          code: sensitiveForkFiles.slice(0, 6).map((f, i) => ({
            num: i + 1,
            text: `+ [Fork Diff vs ${meta.parentFullName ?? "upstream"}] ${f}`,
            highlight: "medium",
          })),
          decoded: `Các tệp nhạy cảm bị thêm/sửa sau khi fork từ ${meta.parentFullName ?? "upstream"}: ${sensitiveForkFiles.join(", ")}`,
          reason:
            "[Rule META-001] Kẻ tấn công thường fork một dự án nổi tiếng rồi chỉ chèn thêm 1-2 tệp làm rối, cấu hình .vscode hoặc hook cài đặt để đánh lừa người dùng.",
        })
      );
    }
  }

  // META-002: Throwaway Account & Single-Commit Facade (Modifier-Only — never pushes clean repo above CLEAN)
  const isNewAccount =
    meta.ownerAccountAgeDays !== undefined && meta.ownerAccountAgeDays < 14;
  const isSingleCommitFacade =
    meta.recentCommitCount !== undefined &&
    meta.recentCommitCount <= 2 &&
    repo.files.length >= 20;
  const isStarAnomaly = meta.stars >= 100 && meta.openIssuesCount === 0 && isSingleCommitFacade;

  if (isNewAccount || isSingleCommitFacade || isStarAnomaly) {
    const signals: string[] = [];
    if (isNewAccount) signals.push(`tài khoản mới tạo ${meta.ownerAccountAgeDays} ngày`);
    if (isSingleCommitFacade) {
      signals.push(`chỉ có ${meta.recentCommitCount} commit nhưng chứa ${repo.files.length} tệp`);
    }
    if (isStarAnomaly) {
      signals.push(`${meta.stars} sao nhưng 0 issues (nghi vấn Stargazer Ghost Network)`);
    }

    findings.push(
      createRawFinding({
        ruleId: "META-002",
        severity: "low",
        layer: 1,
        weight: 15,
        isModifierOnly: true,
        title: `Tín hiệu bất thường về độ tin cậy repository (${signals[0]})`,
        file: "GitHub Metadata",
        line: 1,
        tag: "Repo Reputation",
        code: [
          {
            num: 1,
            text: `Repo: ${meta.fullName} | Stars: ${meta.stars} | Issues: ${meta.openIssuesCount} | Commits: ${meta.recentCommitCount ?? "?"}`,
            highlight: "medium",
          },
          {
            num: 2,
            text: `Dấu hiệu: ${signals.join("; ")}`,
          },
        ],
        decoded: `Bổ trợ ngữ cảnh uy tín: ${signals.join(", ")}.`,
        reason:
          "[Rule META-002] Đây là tín hiệu bổ trợ (Modifier) — tự nó không bao giờ đánh dấu repo sạch thành mã độc, nhưng làm tăng mức cảnh giác khi đi kèm phát hiện đáng ngờ trong mã nguồn.",
      })
    );
  }

  // META-003: High-Risk Social Engineering Lure Topic (Modifier-Only)
  const combinedText = `${meta.repo} ${meta.description ?? ""} ${meta.topics.join(" ")}`;
  const matchedLure = LURE_TOPIC_PATTERNS.find((re) => re.test(combinedText));
  if (matchedLure) {
    findings.push(
      createRawFinding({
        ruleId: "META-003",
        severity: "low",
        layer: 1,
        weight: 15,
        isModifierOnly: true,
        title: "Chủ đề repo thuộc nhóm mồi nhử tấn công phổ biến (Fake CVE PoC / Crack / Crypto Bot)",
        file: "GitHub Metadata",
        line: 1,
        tag: "High-Risk Lure Topic",
        code: [
          {
            num: 1,
            text: `Tên repo: ${meta.fullName}`,
            highlight: "medium",
          },
          {
            num: 2,
            text: `Mô tả: ${meta.description ?? "(Không có mô tả)"}`,
          },
        ],
        decoded: `Tên hoặc mô tả repo khớp mẫu chủ đề hay bị tin tặc giả mạo (${matchedLure.source}).`,
        reason:
          "[Rule META-003] Tín hiệu bổ trợ (Modifier): Một PoC bảo mật minh bạch vẫn có thể sạch hoàn toàn, nhưng cần ưu tiên soi kỹ các tệp build/obfuscation.",
      })
    );
  }

  return findings;
}
