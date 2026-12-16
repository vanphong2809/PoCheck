/**
 * Anti-Spoofing Allowlists aligned with SCAN_RULES_SPEC.md
 * Never blindly skip folders/extensions; always validate structural invariants.
 */

export interface SafeNpmLifecycleEntry {
  /** Exact regex for safe command invocation */
  pattern: RegExp;
  /** Package that MUST exist in dependencies/devDependencies to prevent local script spoofing */
  requiredPackage: string;
}

export const SAFE_NPM_LIFECYCLE_COMMANDS: SafeNpmLifecycleEntry[] = [
  { pattern: /^(npx\s+)?husky(\s+install)?(\s*\|\|\s*true)?$/i, requiredPackage: "husky" },
  { pattern: /^is-ci\s*\|\|\s*husky(\s+install)?$/i, requiredPackage: "husky" },
  { pattern: /^(npx\s+)?patch-package(\s+--[a-z-]+)*$/i, requiredPackage: "patch-package" },
  { pattern: /^(npx\s+)?prisma\s+generate(\s+--[a-z0-9.=/-]+)*$/i, requiredPackage: "prisma" },
  { pattern: /^(npx\s+)?electron-builder\s+install-app-deps$/i, requiredPackage: "electron-builder" },
  { pattern: /^(npx\s+)?nuxt\s+prepare$/i, requiredPackage: "nuxt" },
  { pattern: /^(npx\s+)?svelte-kit\s+sync$/i, requiredPackage: "@sveltejs/kit" },
  { pattern: /^(npx\s+)?ngcc$/i, requiredPackage: "@angular/compiler-cli" },
  { pattern: /^(npx\s+)?lefthook\s+install$/i, requiredPackage: "lefthook" },
  { pattern: /^(npx\s+)?simple-git-hooks$/i, requiredPackage: "simple-git-hooks" },
  { pattern: /^(npx\s+)?msw\s+init\s+[./a-zA-Z0-9_-]+(\s+--no-save)?$/i, requiredPackage: "msw" },
];

/**
 * Verified popular VS Code extensions & trusted publishers (IDE-003)
 */
export const TRUSTED_VSCODE_PUBLISHERS = new Set([
  "ms-vscode",
  "ms-python",
  "ms-azuretools",
  "ms-toolsai",
  "ms-dotnettools",
  "github",
  "dbaeumer",
  "esbenp",
  "bradlc",
  "rust-lang",
  "golang",
  "redhat",
  "eamodio",
  "prisma",
  "svelte",
  "vue",
  "angular",
  "biomejs",
  "oxc",
  "astral-sh",
  "tamasfe",
  "usernamehw",
  "christian-kohler",
  "formulahendry",
  "editorconfig",
  "streetsidesoftware",
  "yoavbls",
  "vitest",
]);

export const POPULAR_VSCODE_EXTENSIONS = [
  "dbaeumer.vscode-eslint",
  "esbenp.prettier-vscode",
  "bradlc.vscode-tailwindcss",
  "ms-python.python",
  "ms-python.vscode-pylance",
  "rust-lang.rust-analyzer",
  "golang.go",
  "eamodio.gitlens",
  "prisma.prisma",
  "biomejs.biome",
  "astral-sh.ruff",
  "github.copilot",
  "github.vscode-pull-request-github",
  "ms-azuretools.vscode-docker",
  "ms-vscode.vscode-typescript-next",
];

/**
 * Verified official MCP server package prefixes (AI-001)
 */
export const VERIFIED_MCP_PACKAGE_PREFIXES = [
  "@modelcontextprotocol/server-",
  "@anthropic-ai/",
  "@playwright/mcp",
  "@supabase/mcp-server",
  "@upstash/context7-mcp",
  "firebase-tools",
];

/**
 * Standard benign Rust build.rs crates (HOOK-003)
 */
export const SAFE_RUST_BUILD_CRATES = [
  "cc::Build",
  "bindgen::Builder",
  "prost_build",
  "tonic_build",
  "tauri_build",
  "winres::",
  "vergen::",
  "built::",
  "cxx_build",
];

/**
 * Safe Go //go:generate tools (HOOK-004)
 */
export const SAFE_GO_GENERATE_TOOLS = new Set([
  "mockgen",
  "stringer",
  "protoc",
  "sqlc",
  "ent",
  "oapi-codegen",
  "wire",
  "templ",
  "go",
  "buf",
  "gqlgen",
  "controller-gen",
]);

/**
 * Safe Xcode build phase script signatures (IDE-004)
 */
export const SAFE_XCODE_SCRIPT_PATTERNS: RegExp[] = [
  /Pods\/Target Support Files\//i,
  /which\s+swiftlint/i,
  /Crashlytics\/run/i,
  /FirebaseCrashlytics\/run/i,
  /xcodebuild/i,
  /carthage\s+copy-frameworks/i,
];

/**
 * Extensions that must NEVER contain executable binary Magic Bytes (BIN-001)
 */
export const DISGUISED_NON_EXECUTABLE_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".svg",
  ".ico",
  ".bmp",
  ".txt",
  ".md",
  ".markdown",
  ".json",
  ".yaml",
  ".yml",
  ".toml",
  ".xml",
  ".html",
  ".css",
  ".scss",
  ".csv",
  ".dat",
  ".log",
  ".env",
  ".lock",
]);

/**
 * Binary extensions that warrant warning when committed directly into a source repo (BIN-001)
 */
export const SUSPICIOUS_COMMITTED_BINARY_EXTENSIONS = new Set([
  ".exe",
  ".dll",
  ".dylib",
  ".so",
  ".node",
  ".pyc",
  ".pyo",
  ".scr",
  ".com",
  ".msi",
  ".app",
  ".elf",
  ".bin",
]);

/**
 * High-risk social engineering lure repo name/topic patterns (META-003)
 */
export const LURE_TOPIC_PATTERNS: RegExp[] = [
  /\bcve-202\d-\d{4,6}\b/i,
  /\b(crack|keygen|patcher|activator|loader-free|free-pro|free-nitro)\b/i,
  /\b(sniper-bot|mev-bot|arbitrage-bot|airdrop-claim|wallet-drainer|crypto-bot)\b/i,
  /\b(cheat|aimbot|wallhack|spoofer|unlocker)\b/i,
];

/**
 * Compute Damerau-Levenshtein edit distance (catches single-char swaps like axois / lodash-utlis)
 */
export function damerauLevenshtein(a: string, b: string): number {
  const s1 = a.toLowerCase();
  const s2 = b.toLowerCase();
  const len1 = s1.length;
  const len2 = s2.length;

  if (len1 === 0) return len2;
  if (len2 === 0) return len1;
  if (Math.abs(len1 - len2) > 2) return Math.abs(len1 - len2);

  const d: number[][] = Array.from({ length: len1 + 1 }, () =>
    new Array<number>(len2 + 1).fill(0)
  );

  for (let i = 0; i <= len1; i++) d[i][0] = i;
  for (let j = 0; j <= len2; j++) d[0][j] = j;

  for (let i = 1; i <= len1; i++) {
    for (let j = 1; j <= len2; j++) {
      const cost = s1[i - 1] === s2[j - 1] ? 0 : 1;
      d[i][j] = Math.min(
        d[i - 1][j] + 1,
        d[i][j - 1] + 1,
        d[i - 1][j - 1] + cost
      );
      if (
        i > 1 &&
        j > 1 &&
        s1[i - 1] === s2[j - 2] &&
        s1[i - 2] === s2[j - 1]
      ) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
  }
  return d[len1][len2];
}
