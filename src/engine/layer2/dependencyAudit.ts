import path from "node:path";
import type { DependencyAuditItem } from "@/types/scan";
import { damerauLevenshtein } from "@/config/allowlists";
import {
  buildCodeSnippet,
  createRawFinding,
  getLineNumberAtIndex,
  type RawFinding,
  type VirtualFile,
  type VirtualRepo,
} from "@/engine/types";

export interface ExtractedDependency {
  name: string;
  rawVersion: string;
  cleanVersion?: string;
  ecosystem: "npm" | "PyPI" | "crates.io" | "Go";
  isDev: boolean;
  sourceFile: string;
  line: number;
}

export interface DependencyAuditResult {
  findings: RawFinding[];
  deps: DependencyAuditItem[];
  osvQueriedCount: number;
  osvFailed: boolean;
}

export interface OsvVulnerabilitySummary {
  id: string;
  summary?: string;
  severity?: Array<{ type: string; score: string }>;
  database_specific?: { severity?: string };
}

export interface OsvQueryBatchResponse {
  results?: Array<{
    vulns?: OsvVulnerabilitySummary[];
  }>;
}

export interface DependencyAuditOptions {
  enableOsvNetwork?: boolean;
  fetchImpl?: typeof fetch;
}

const TRUSTED_NPM_REGISTRY_HOSTS = new Set([
  "registry.npmjs.org",
  "registry.yarnpkg.com",
  "npm.pkg.github.com",
]);

const POPULAR_NPM_PACKAGES = [
  "react",
  "react-dom",
  "next",
  "vue",
  "svelte",
  "angular",
  "axios",
  "lodash",
  "express",
  "chalk",
  "commander",
  "inquirer",
  "dotenv",
  "jsonwebtoken",
  "bcrypt",
  "bcryptjs",
  "mongoose",
  "prisma",
  "sequelize",
  "typeorm",
  "zod",
  "yup",
  "joi",
  "webpack",
  "vite",
  "esbuild",
  "rollup",
  "typescript",
  "eslint",
  "prettier",
  "vitest",
  "jest",
  "mocha",
  "tailwindcss",
  "postcss",
  "autoprefixer",
  "lucide-react",
  "ethers",
  "web3",
  "ws",
  "socket.io",
  "cors",
  "helmet",
  "morgan",
  "multer",
  "sharp",
  "puppeteer",
  "playwright",
  "cheerio",
  "dayjs",
  "moment",
  "date-fns",
  "uuid",
  "nanoid",
  "semver",
  "minimist",
  "yargs",
  "ora",
  "boxen",
  "execa",
  "glob",
  "chokidar",
  "nodemon",
  "husky",
  "colors",
  "debug",
  "qs",
  "got",
  "node-fetch",
  "undici",
  "cross-env",
  "rimraf",
  "mkdirp",
  "tar",
  "adm-zip",
  "archiver",
  "form-data",
  "crypto-js",
  "openai",
  "anthropic",
];

const POPULAR_PYPI_PACKAGES = [
  "requests",
  "urllib3",
  "httpx",
  "aiohttp",
  "flask",
  "django",
  "fastapi",
  "uvicorn",
  "starlette",
  "pydantic",
  "sqlalchemy",
  "numpy",
  "pandas",
  "scipy",
  "scikit-learn",
  "matplotlib",
  "pillow",
  "torch",
  "tensorflow",
  "transformers",
  "openai",
  "anthropic",
  "langchain",
  "cryptography",
  "pycryptodome",
  "paramiko",
  "boto3",
  "botocore",
  "pytest",
  "black",
  "ruff",
  "mypy",
  "celery",
  "redis",
  "pymongo",
  "psycopg2",
  "beautifulsoup4",
  "selenium",
  "playwright",
  "click",
  "typer",
  "rich",
  "pyyaml",
  "python-dotenv",
  "jinja2",
  "colorama",
  "tqdm",
  "psutil",
  "pyjwt",
];

const POPULAR_CRATES_PACKAGES = [
  "serde",
  "serde_json",
  "tokio",
  "reqwest",
  "clap",
  "anyhow",
  "thiserror",
  "tracing",
  "axum",
  "actix-web",
  "hyper",
  "rand",
  "chrono",
  "regex",
  "prost",
  "tonic",
  "sqlx",
  "diesel",
  "uuid",
  "log",
  "env_logger",
  "futures",
  "bytes",
];

/**
 * Known legitimate forks/wrappers/siblings that look close to popular packages (Zero False Positives)
 */
const LEGITIMATE_SIMILAR_PACKAGES = new Set([
  "lodash-es",
  "lodash-fp",
  "axios-retry",
  "axios-mock-adapter",
  "fastapi-users",
  "react-dom",
  "react-router",
  "react-query",
  "express-session",
  "express-rate-limit",
  "express-validator",
  "eslint-config-next",
  "lucide-react",
  "date-fns",
  "crypto-js",
  "node-fetch",
  "cross-env",
  "python-dotenv",
  "pyyaml",
  "pyjwt",
  "psycopg2-binary",
  "requests-oauthlib",
  "requests-mock",
  "flask-cors",
  "flask-login",
  "django-cors-headers",
  "django-rest-framework",
  "postcss-loader",
  "vitest",
  "jest-dom",
  "bcryptjs",
  "types",
  "chalk-template",
  "tar-stream",
  "zod-to-json-schema",
]);

const COMMON_SUFFIX_WORDS = new Set([
  "utils",
  "util",
  "helper",
  "helpers",
  "core",
  "cli",
  "sdk",
  "client",
  "server",
  "types",
  "plugin",
  "loader",
  "kit",
  "tools",
  "lib",
]);

function cleanSemver(raw: string): string | undefined {
  const trimmed = raw.trim();
  const match = trimmed.match(/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/);
  return match?.[1];
}

function findKeyLine(content: string, key: string): number {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = new RegExp(`["']${escaped}["']\\s*:`).exec(content);
  return m ? getLineNumberAtIndex(content, m.index) : 1;
}

/**
 * Extract dependencies from package.json, requirements.txt, pyproject.toml, Cargo.toml, go.mod
 */
export function extractDependencies(repo: VirtualRepo): ExtractedDependency[] {
  const deps: ExtractedDependency[] = [];

  for (const file of repo.files) {
    if (file.isBinary || !file.content) continue;
    const base = path.basename(file.path).toLowerCase();
    const content = file.content;

    if (base === "package.json") {
      try {
        const parsed = JSON.parse(content) as Record<string, unknown>;
        const sections: Array<[string, boolean]> = [
          ["dependencies", false],
          ["optionalDependencies", false],
          ["peerDependencies", false],
          ["devDependencies", true],
        ];
        for (const [sec, isDev] of sections) {
          const obj = parsed[sec];
          if (obj && typeof obj === "object" && !Array.isArray(obj)) {
            for (const [name, rawVer] of Object.entries(obj as Record<string, unknown>)) {
              if (typeof rawVer !== "string") continue;
              deps.push({
                name,
                rawVersion: rawVer,
                cleanVersion: cleanSemver(rawVer),
                ecosystem: "npm",
                isDev,
                sourceFile: file.path,
                line: findKeyLine(content, name),
              });
            }
          }
        }
      } catch {
        // Ignore malformed package.json
      }
    } else if (base === "requirements.txt" || /^requirements-[a-z0-9_-]+\.txt$/.test(base)) {
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].split("#")[0].trim();
        if (!line || line.startsWith("-")) continue;

        // Direct URL / git+ dependency
        if (/^(?:git\+)?https?:\/\//i.test(line) || /\s*@\s*(?:git\+)?https?:\/\//i.test(line)) {
          const atParts = line.split("@");
          const pkgName = atParts.length > 1 ? atParts[0].trim() : line.slice(0, 60);
          const rawVer = atParts.length > 1 ? atParts.slice(1).join("@").trim() : line;
          deps.push({
            name: pkgName,
            rawVersion: rawVer,
            ecosystem: "PyPI",
            isDev: base.includes("dev") || base.includes("test"),
            sourceFile: file.path,
            line: i + 1,
          });
          continue;
        }

        const m = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*([=<>!~]=?.*)?$/);
        if (m) {
          const rawVer = (m[2] ?? "*").trim();
          deps.push({
            name: m[1],
            rawVersion: rawVer,
            cleanVersion: cleanSemver(rawVer),
            ecosystem: "PyPI",
            isDev: base.includes("dev") || base.includes("test"),
            sourceFile: file.path,
            line: i + 1,
          });
        }
      }
    } else if (base === "pyproject.toml") {
      // 1) Parse PEP 621 dependencies = [ ... ]
      const depsBlock = /^\s*dependencies\s*=\s*\[([\s\S]*?)\]/m.exec(content);
      if (depsBlock) {
        const itemRe = /["']([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*([^"']*)["']/g;
        let m: RegExpExecArray | null;
        while ((m = itemRe.exec(depsBlock[1])) !== null) {
          const rawVer = (m[2] ?? "*").trim();
          deps.push({
            name: m[1],
            rawVersion: rawVer || "*",
            cleanVersion: cleanSemver(rawVer),
            ecosystem: "PyPI",
            isDev: false,
            sourceFile: file.path,
            line: getLineNumberAtIndex(content, depsBlock.index + m.index),
          });
        }
      }

      // 2) Parse Poetry [tool.poetry.dependencies] & [tool.poetry.group.*.dependencies] / [tool.poetry.dev-dependencies]
      const lines = content.split(/\r?\n/);
      let inPoetryDeps = false;
      let isPoetryDev = false;
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i].trim();
        if (trimmed.startsWith("[")) {
          inPoetryDeps =
            /^\[tool\.poetry(?:\.group\.[A-Za-z0-9_-]+)?\.(?:dev-)?dependencies\]$/i.test(trimmed);
          isPoetryDev = /dev/i.test(trimmed);
          continue;
        }
        if (!inPoetryDeps || !trimmed || trimmed.startsWith("#")) continue;
        const m = trimmed.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
        if (m) {
          const pkgName = m[1];
          if (pkgName.toLowerCase() === "python") continue;
          const rawVal = m[2].trim().replace(/^["']|["']$/g, "");
          deps.push({
            name: pkgName,
            rawVersion: rawVal,
            cleanVersion: cleanSemver(rawVal),
            ecosystem: "PyPI",
            isDev: isPoetryDev,
            sourceFile: file.path,
            line: i + 1,
          });
        }
      }
    } else if (base === "cargo.toml") {
      const lines = content.split(/\r?\n/);
      let inDeps = false;
      let isDev = false;
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i].trim();
        if (trimmed.startsWith("[")) {
          inDeps = /^\[(dev-|build-)?dependencies\]/i.test(trimmed);
          isDev = /^\[dev-dependencies\]/i.test(trimmed);
          continue;
        }
        if (!inDeps || !trimmed || trimmed.startsWith("#")) continue;
        const m = trimmed.match(/^([A-Za-z0-9_-]+)\s*=\s*(.+)$/);
        if (m) {
          deps.push({
            name: m[1],
            rawVersion: m[2].trim(),
            cleanVersion: cleanSemver(m[2]),
            ecosystem: "crates.io",
            isDev,
            sourceFile: file.path,
            line: i + 1,
          });
        }
      }
    } else if (base === "go.mod") {
      const lines = content.split(/\r?\n/);
      let inRequire = false;
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i].split("//")[0].trim();
        if (trimmed.startsWith("require (")) {
          inRequire = true;
          continue;
        }
        if (inRequire && trimmed === ")") {
          inRequire = false;
          continue;
        }
        const singleReq = trimmed.startsWith("require ")
          ? trimmed.slice("require ".length).trim()
          : inRequire
            ? trimmed
            : "";
        if (!singleReq) continue;
        const parts = singleReq.split(/\s+/);
        if (parts.length >= 2) {
          deps.push({
            name: parts[0],
            rawVersion: parts[1],
            cleanVersion: parts[1].replace(/^v/, ""),
            ecosystem: "Go",
            isDev: false,
            sourceFile: file.path,
            line: i + 1,
          });
        }
      }
    }
  }

  return deps;
}

/**
 * DEP-002: Detect Typosquatting & AI Slopsquatting package names
 */
export function detectTyposquatTarget(
  pkgName: string,
  ecosystem: ExtractedDependency["ecosystem"]
): string | null {
  const lower = pkgName.toLowerCase();
  if (lower.length < 4) return null;
  if (LEGITIMATE_SIMILAR_PACKAGES.has(lower)) return null;

  // Ignore scoped official packages like @types/*, @babel/*, @radix-ui/*, @next/*
  if (lower.startsWith("@")) return null;

  const catalog =
    ecosystem === "npm"
      ? POPULAR_NPM_PACKAGES
      : ecosystem === "PyPI"
        ? POPULAR_PYPI_PACKAGES
        : ecosystem === "crates.io"
          ? POPULAR_CRATES_PACKAGES
          : [];

  if (catalog.length === 0) return null;
  if (catalog.includes(lower)) return null;

  // 1. Direct Damerau-Levenshtein distance === 1 against popular packages (e.g. axois -> axios, reqeusts -> requests)
  for (const pop of catalog) {
    if (pop.length < 4) continue;
    if (Math.abs(pop.length - lower.length) > 1) continue;
    if (damerauLevenshtein(lower, pop) === 1) {
      return pop;
    }
  }

  // 2. Hyphenated typosquatting (e.g. "axois-helper" where prefix is dist-1 of "axios",
  //    or "lodash-utlis" where prefix is popular "lodash" and suffix is dist-1 of "utils")
  if (lower.includes("-")) {
    const parts = lower.split("-");
    const prefix = parts[0];
    const suffix = parts.slice(1).join("-");

    if (prefix.length >= 4 && !catalog.includes(prefix)) {
      for (const pop of catalog) {
        if (pop.length >= 4 && damerauLevenshtein(prefix, pop) === 1) {
          return pop;
        }
      }
    }
    if (catalog.includes(prefix) && suffix.length >= 4 && !COMMON_SUFFIX_WORDS.has(suffix)) {
      for (const word of COMMON_SUFFIX_WORDS) {
        if (damerauLevenshtein(suffix, word) === 1) {
          return `${prefix}-${word}`;
        }
      }
    }
  }

  return null;
}

/**
 * DEP-003: Check direct URL dependencies in manifests & Lockfile Tarball Hijack in package-lock.json / yarn.lock
 */
function scanLockfilesAndDirectUrls(
  repo: VirtualRepo,
  extractedDeps: ExtractedDependency[]
): { findings: RawFinding[]; hijackedNames: Map<string, string> } {
  const findings: RawFinding[] = [];
  const hijackedNames = new Map<string, string>();
  const repoOwner = repo.metadata.owner.toLowerCase();

  // 1. Direct external tarball / raw IP / suspicious Git URL in package.json or requirements.txt
  for (const dep of extractedDeps) {
    const raw = dep.rawVersion.trim();
    if (
      raw.startsWith("workspace:") ||
      raw.startsWith("file:./") ||
      raw.startsWith("file:../") ||
      raw.startsWith("link:")
    ) {
      continue;
    }

    const urlMatch = raw.match(/(?:git\+)?(https?:\/\/[^\s'"`#]+)/i);
    if (!urlMatch) continue;
    const urlStr = urlMatch[1];

    try {
      const parsed = new URL(urlStr);
      const host = parsed.hostname.toLowerCase();
      if (TRUSTED_NPM_REGISTRY_HOSTS.has(host) || host === "files.pythonhosted.org") {
        continue;
      }
      // Allow git dependency pointing to the same GitHub owner/org
      if (host === "github.com" && repoOwner && parsed.pathname.toLowerCase().startsWith(`/${repoOwner}/`)) {
        continue;
      }

      const isRawIp = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
      const isTarball = /\.(?:tgz|tar\.gz|zip)(?:$|\?)/i.test(parsed.pathname);
      const fileObj = repo.files.find((f) => f.path === dep.sourceFile);
      const severity = isRawIp || isTarball ? "critical" : "high";
      const weight = isRawIp ? 92 : isTarball ? 88 : 72;

      hijackedNames.set(dep.name, `Cài trực tiếp từ URL ngoài: ${urlStr}`);
      findings.push(
        createRawFinding({
          ruleId: "DEP-003",
          severity,
          layer: 2,
          weight,
          isHardFloor: severity === "critical",
          title: `Phụ thuộc cài trực tiếp từ URL ngoài (${dep.name}) tại ${dep.sourceFile}`,
          file: dep.sourceFile,
          line: dep.line,
          tag: "Direct URL Dependency",
          code: fileObj?.content
            ? buildCodeSnippet(fileObj.content, dep.line, severity, {
                label: "EXTERNAL TARBALL",
                tone: "critical",
              })
            : [],
          decoded: `Gói "${dep.name}" không tải từ registry chính thức mà trỏ trực tiếp tới ${urlStr}.`,
          reason:
            "Khai báo dependency trỏ thẳng tới file .tgz/.zip trên host lạ hoặc IP trần bỏ qua toàn bộ kiểm duyệt của npm/PyPI và có thể chứa mã độc cài sẵn.",
        })
      );
    } catch {
      // Malformed URL
    }
  }

  // 2. Lockfile Tarball Hijack (package-lock.json & yarn.lock)
  const declaredNormalNpm = new Set(
    extractedDeps
      .filter((d) => d.ecosystem === "npm" && !/^https?:\/\//i.test(d.rawVersion))
      .map((d) => d.name)
  );

  for (const file of repo.files) {
    if (file.isBinary || !file.content) continue;
    const base = path.basename(file.path).toLowerCase();
    const content = file.content;

    if (base === "package-lock.json") {
      try {
        const lock = JSON.parse(content) as {
          packages?: Record<string, { resolved?: string }>;
          dependencies?: Record<string, { resolved?: string }>;
        };
        const entries: Array<[string, string]> = [];
        if (lock.packages) {
          for (const [pkgPath, info] of Object.entries(lock.packages)) {
            if (info?.resolved && typeof info.resolved === "string") {
              const name = pkgPath.replace(/^.*node_modules\//, "");
              entries.push([name || pkgPath, info.resolved]);
            }
          }
        }
        if (lock.dependencies) {
          for (const [name, info] of Object.entries(lock.dependencies)) {
            if (info?.resolved && typeof info.resolved === "string") {
              entries.push([name, info.resolved]);
            }
          }
        }

        for (const [pkgName, resolvedUrl] of entries) {
          if (!/^https?:\/\//i.test(resolvedUrl)) continue;
          let host = "";
          try {
            host = new URL(resolvedUrl).hostname.toLowerCase();
          } catch {
            continue;
          }
          if (TRUSTED_NPM_REGISTRY_HOSTS.has(host)) continue;

          const idx = content.indexOf(resolvedUrl);
          const line = idx >= 0 ? getLineNumberAtIndex(content, idx) : 1;
          const isStealthSwap = declaredNormalNpm.has(pkgName);

          hijackedNames.set(pkgName, `Lockfile Hijack → ${resolvedUrl}`);
          findings.push(
            createRawFinding({
              ruleId: "DEP-003",
              severity: "critical",
              layer: 2,
              weight: isStealthSwap ? 92 : 85,
              isHardFloor: true,
              title: `Lockfile Tarball Hijack: gói "${pkgName}" trỏ tới ${host}`,
              file: file.path,
              line,
              tag: "Lockfile Injection",
              code: buildCodeSnippet(content, line, "critical", {
                label: "LOCKFILE HIJACK",
                tone: "critical",
              }),
              decoded: `Trường "resolved" của gói "${pkgName}" trong ${file.path} bị tráo sang URL ngoài registry: ${resolvedUrl}`,
              reason:
                "Kỹ thuật Lockfile Injection: package.json nhìn hoàn toàn bình thường nhưng package-lock.json âm thầm chuyển hướng tải gói về máy chủ của kẻ tấn công khi chạy npm ci/install.",
            })
          );
          break; // Avoid duplicate floods if lockfile has many tampered entries
        }
      } catch {
        // Ignore invalid JSON lockfile
      }
    } else if (base === "yarn.lock") {
      const resolvedRe = /resolved\s+["']?(https?:\/\/[^\s"']+)["']?/gi;
      let m: RegExpExecArray | null;
      while ((m = resolvedRe.exec(content)) !== null) {
        const resolvedUrl = m[1];
        let host = "";
        try {
          host = new URL(resolvedUrl).hostname.toLowerCase();
        } catch {
          continue;
        }
        if (TRUSTED_NPM_REGISTRY_HOSTS.has(host)) continue;

        const line = getLineNumberAtIndex(content, m.index);
        hijackedNames.set(host, `Yarn Lockfile Hijack → ${resolvedUrl}`);
        findings.push(
          createRawFinding({
            ruleId: "DEP-003",
            severity: "critical",
            layer: 2,
            weight: 90,
            isHardFloor: true,
            title: `Yarn Lockfile Hijack trỏ tới máy chủ ngoài (${host})`,
            file: file.path,
            line,
            tag: "Lockfile Injection",
            code: buildCodeSnippet(content, line, "critical", {
              label: "LOCKFILE HIJACK",
              tone: "critical",
            }),
            decoded: `yarn.lock trỏ trường resolved sang máy chủ ngoài registry chính thức: ${resolvedUrl}`,
            reason:
              "Tráo URL trong yarn.lock cho phép cài mã độc ngầm mà không thay đổi package.json.",
          })
        );
        break;
      }
    } else if (base === "pnpm-lock.yaml") {
      const tarballRe = /\btarball\s*:\s*['"]?(https?:\/\/[^\s'"#},]+)['"]?/gi;
      let m: RegExpExecArray | null;
      while ((m = tarballRe.exec(content)) !== null) {
        const tarballUrl = m[1];
        let host = "";
        try {
          host = new URL(tarballUrl).hostname.toLowerCase();
        } catch {
          continue;
        }
        if (TRUSTED_NPM_REGISTRY_HOSTS.has(host)) continue;

        const line = getLineNumberAtIndex(content, m.index);
        hijackedNames.set(host, `pnpm Lockfile Hijack → ${tarballUrl}`);
        findings.push(
          createRawFinding({
            ruleId: "DEP-003",
            severity: "critical",
            layer: 2,
            weight: 90,
            isHardFloor: true,
            title: `pnpm Lockfile Tarball Hijack trỏ tới máy chủ ngoài (${host})`,
            file: file.path,
            line,
            tag: "Lockfile Injection",
            code: buildCodeSnippet(content, line, "critical", {
              label: "LOCKFILE HIJACK",
              tone: "critical",
            }),
            decoded: `pnpm-lock.yaml trỏ trường tarball sang máy chủ ngoài registry chính thức: ${tarballUrl}`,
            reason:
              "Tráo URL tarball trong pnpm-lock.yaml cho phép cài mã độc ngầm khi chạy pnpm install mà không thay đổi package.json.",
          })
        );
        break;
      }
    }
  }

  return { findings, hijackedNames };
}

/**
 * DEP-001: Query OSV.dev Batch API across ALL packages in chunks of 80 (never truncates at 80!).
 */
async function queryOsvBatch(
  deps: ExtractedDependency[],
  fetchImpl: typeof fetch
): Promise<{
  vulnsByIdx: Map<number, OsvVulnerabilitySummary[]>;
  queriedIdxSet: Set<number>;
  hadError: boolean;
}> {
  const vulnsByIdx = new Map<number, OsvVulnerabilitySummary[]>();
  const queriedIdxSet = new Set<number>();
  let hadError = false;
  const queryable: Array<{ idx: number; dep: ExtractedDependency }> = [];

  for (let i = 0; i < deps.length; i++) {
    const dep = deps[i];
    if (/^https?:\/\//i.test(dep.rawVersion) || dep.rawVersion.startsWith("workspace:")) {
      continue;
    }
    queryable.push({ idx: i, dep });
  }

  if (queryable.length === 0) {
    return { vulnsByIdx, queriedIdxSet, hadError: false };
  }

  const CHUNK_SIZE = 80;
  for (let offset = 0; offset < queryable.length; offset += CHUNK_SIZE) {
    const batchSlice = queryable.slice(offset, offset + CHUNK_SIZE);
    const queries = batchSlice.map(({ dep }) => ({
      package: {
        name: dep.name,
        ecosystem: dep.ecosystem,
      },
      ...(dep.cleanVersion ? { version: dep.cleanVersion } : {}),
    }));

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 7000);
      const response = await fetchImpl("https://api.osv.dev/v1/querybatch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ queries }),
        signal: controller.signal,
      });
      clearTimeout(timer);

      if (!response.ok) {
        hadError = true;
        continue;
      }
      const data = (await response.json()) as OsvQueryBatchResponse;
      if (!Array.isArray(data.results)) {
        hadError = true;
        continue;
      }

      for (let i = 0; i < batchSlice.length; i++) {
        queriedIdxSet.add(batchSlice[i].idx);
        const vulns = data.results[i]?.vulns;
        if (Array.isArray(vulns) && vulns.length > 0) {
          vulnsByIdx.set(batchSlice[i].idx, vulns);
        }
      }
    } catch {
      hadError = true;
    }
  }

  return { vulnsByIdx, queriedIdxSet, hadError };
}

/**
 * Run full Supply Chain & Dependency Audit (DEP-001, DEP-002, DEP-003)
 */
export async function runDependencyAudit(
  repo: VirtualRepo,
  options: DependencyAuditOptions = {}
): Promise<DependencyAuditResult> {
  const findings: RawFinding[] = [];
  const extracted = extractDependencies(repo);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const enableOsv = options.enableOsvNetwork ?? true;

  // 1. DEP-003: Lockfile Hijack & Direct URL Dependencies
  const { findings: dep003Findings, hijackedNames } = scanLockfilesAndDirectUrls(repo, extracted);
  findings.push(...dep003Findings);

  // 2. DEP-002: Typosquatting Detector
  const typosquatMap = new Map<string, string>();
  for (const dep of extracted) {
    if (hijackedNames.has(dep.name)) continue;
    const target = detectTyposquatTarget(dep.name, dep.ecosystem);
    if (target) {
      typosquatMap.set(dep.name, target);
      const fileObj = repo.files.find((f) => f.path === dep.sourceFile);
      findings.push(
        createRawFinding({
          ruleId: "DEP-002",
          severity: "high",
          layer: 2,
          weight: 74,
          title: `Nghi vấn gói Typosquatting "${dep.name}" (giả mạo "${target}")`,
          file: dep.sourceFile,
          line: dep.line,
          tag: "Typosquatting",
          code: fileObj?.content
            ? buildCodeSnippet(fileObj.content, dep.line, "high", {
                label: `TYPOSQUAT ≈ ${target}`,
                tone: "warning",
              })
            : [],
          decoded: `Tên gói "${dep.name}" (${dep.ecosystem}) lệch đúng 1 ký tự so với thư viện phổ biến "${target}".`,
          reason:
            "Kẻ tấn công thường đăng ký tên gói sai chính tả (Typosquatting / AI Slopsquatting) để lừa lập trình viên cài đặt mã độc thay cho thư viện chính thức.",
        })
      );
    }
  }

  // 3. DEP-001: OSV.dev Batch Query (distinguish MAL-* malware from regular CVEs)
  const osvOutcome =
    enableOsv && fetchImpl
      ? await queryOsvBatch(extracted, fetchImpl)
      : {
          vulnsByIdx: new Map<number, OsvVulnerabilitySummary[]>(),
          queriedIdxSet: new Set<number>(),
          hadError: false,
        };
  const osvMap = osvOutcome.vulnsByIdx;
  const depItems: DependencyAuditItem[] = [];

  for (let i = 0; i < extracted.length; i++) {
    const dep = extracted[i];
    const vulns = osvMap.get(i) ?? [];
    const malVuln = vulns.find((v) => v.id.startsWith("MAL-"));
    const criticalCve = vulns.find(
      (v) =>
        !v.id.startsWith("MAL-") &&
        (v.database_specific?.severity?.toUpperCase() === "CRITICAL" ||
          /remote code execution|\bRCE\b/i.test(v.summary ?? ""))
    );

    if (malVuln) {
      const fileObj = repo.files.find((f) => f.path === dep.sourceFile);
      findings.push(
        createRawFinding({
          ruleId: "DEP-001",
          severity: "critical",
          layer: 2,
          weight: 95,
          isHardFloor: true,
          title: `Phát hiện gói mã độc đã xác nhận trên OSV.dev (${malVuln.id}: ${dep.name})`,
          file: dep.sourceFile,
          line: dep.line,
          tag: "OSV Malicious Package",
          code: fileObj?.content
            ? buildCodeSnippet(fileObj.content, dep.line, "critical", {
                label: malVuln.id,
                tone: "critical",
              })
            : [],
          decoded: `Gói "${dep.name}@${dep.rawVersion}" khớp trực tiếp mã cảnh báo mã độc OpenSSF ${malVuln.id}${malVuln.summary ? `: ${malVuln.summary}` : ""}.`,
          reason:
            "Mã định danh MAL-* trong cơ sở dữ liệu OpenSSF/OSV.dev xác nhận đây là gói chứa mã độc có chủ đích, không phải lỗi bảo mật thông thường.",
        })
      );
      depItems.push({
        name: dep.name,
        version: dep.rawVersion,
        ecosystem: dep.ecosystem,
        status: "critical",
        osvId: malVuln.id,
        detail: `Xác nhận gói mã độc (${malVuln.id})${malVuln.summary ? ` — ${malVuln.summary}` : ""}`,
      });
    } else if (hijackedNames.has(dep.name)) {
      depItems.push({
        name: dep.name,
        version: dep.rawVersion,
        ecosystem: dep.ecosystem,
        status: "critical",
        detail: hijackedNames.get(dep.name)!,
      });
    } else if (typosquatMap.has(dep.name)) {
      depItems.push({
        name: dep.name,
        version: dep.rawVersion,
        ecosystem: dep.ecosystem,
        status: "high",
        detail: `Nghi vấn Typosquatting — giống tên gói chuẩn "${typosquatMap.get(dep.name)}"`,
      });
    } else if (criticalCve && !dep.isDev) {
      // Distinguish CVE from malware: MEDIUM caution (+42), NOT CRITICAL malware!
      const fileObj = repo.files.find((f) => f.path === dep.sourceFile);
      findings.push(
        createRawFinding({
          ruleId: "DEP-001",
          severity: "medium",
          layer: 2,
          weight: 42,
          title: `Thư viện "${dep.name}" có lỗ hổng CVE nghiêm trọng (${criticalCve.id})`,
          file: dep.sourceFile,
          line: dep.line,
          tag: "Critical CVE (Not Malware)",
          code: fileObj?.content
            ? buildCodeSnippet(fileObj.content, dep.line, "medium")
            : [],
          decoded: `OSV.dev ghi nhận lỗ hổng ${criticalCve.id} trên ${dep.name}@${dep.rawVersion}. Đây là lỗ hổng phiên bản cũ, không phải mã độc cố ý.`,
          reason:
            "Phân tách rõ giữa lỗ hổng thư viện cũ (CVE) và mã độc (MAL-*). Khuyến nghị nâng cấp phiên bản gói sau khi clone.",
        })
      );
      depItems.push({
        name: dep.name,
        version: dep.rawVersion,
        ecosystem: dep.ecosystem,
        status: "medium",
        osvId: criticalCve.id,
        detail: `Lỗ hổng phiên bản cũ (${criticalCve.id}) — nên cập nhật`,
      });
    } else if (vulns.length > 0) {
      // Low/Medium or devDependency CVE -> informational note in Dependencies tab only (0 malware points)
      depItems.push({
        name: dep.name,
        version: dep.rawVersion,
        ecosystem: dep.ecosystem,
        status: "clean",
        osvId: vulns[0].id,
        detail: `Lưu ý ${dep.isDev ? "devDependency " : ""}(${vulns[0].id}) — không phải mã độc`,
      });
    } else {
      const verifiedClean = osvOutcome.queriedIdxSet.has(i);
      depItems.push({
        name: dep.name,
        version: dep.rawVersion,
        ecosystem: dep.ecosystem,
        status: "clean",
        detail: !enableOsv
          ? "Chưa bật tra cứu OSV mạng"
          : verifiedClean
            ? "An toàn (đã xác minh OSV.dev)"
            : osvOutcome.hadError
              ? "Chưa xác minh (lỗi kết nối OSV.dev)"
              : "Phụ thuộc nội bộ (workspace/local)",
      });
    }
  }

  return {
    findings,
    deps: depItems,
    osvQueriedCount: osvOutcome.queriedIdxSet.size,
    osvFailed: osvOutcome.hadError,
  };
}
