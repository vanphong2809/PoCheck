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
 * Cryptographically verified SHA-256 digests of official unmodified release/build helper binaries (BIN-001).
 * Keyed strictly by full-file lowercase SHA-256 hex digest (NEVER by filename alone, preventing spoofing).
 */
export const VERIFIED_RELEASE_BINARY_SHA256 = new Map<string, string>([
  // Official Sparkle 2.9.4 macOS EdDSA updater tool
  [
    "bfb52400c3da18bb4c251ac4818c2c2e1e31c2e649a45b31c11109b6e57b34ad",
    "Sparkle 2.9.4 official EdDSA sign_update (org.sparkle-project.Sparkle.sign-update)",
  ],
  // Official ExifTool 13.59 Win32 standalone distribution (exiftool.org / OliverBetz.de — verified per-file to catch DLL sideloading)
  ["5404a3c38f094ca1ea5e73811b9f2bdcfec9c4a574484dc33229046be8919dfd", "ExifTool 13.59 official Win32 launcher (exiftool.exe)"],
  ["7fb8b81bcd0503954973f8c0127558768345a27d622fe136b8468659745dc291", "ExifTool 13.59 official Win32 runtime (perl.exe)"],
  ["d50c3d8624e607e4c461d26cb20dcdcde475d2cd33c21c59a1f2cf6a9c513624", "ExifTool 13.59 official Win32 runtime (perl532.dll)"],
  ["d4c477aeae223a49fb853ce19843c6f249c11b96eba2694d1c73a69149e6edd1", "ExifTool 13.59 official Win32 runtime (libgcc_s_dw2-1.dll)"],
  ["405a9f370436f8adbcfbfa9e4fee242264ae53ae631c32df5835ffc814fb2e22", "ExifTool 13.59 official Win32 runtime (liblzma-5_.dll)"],
  ["213fe1b03d6de98cbee1db3b6b573b40df1a2861284a2def973ea77d7ad6c83e", "ExifTool 13.59 official Win32 runtime (libstdc++-6.dll)"],
  ["557cdf8a156542a4a3c2f29ed8f45202bb7594e153f627aef8b478cfbf637480", "ExifTool 13.59 official Win32 runtime (libwinpthread-1.dll)"],
  ["b2e387f3165db585b2aa78b0076cf7d9c540fd2c8d2f1e35cb20e0bded7c2eb8", "ExifTool 13.59 official Win32 runtime (B.xs.dll)"],
  ["f0c2ace60fc8b39e445f11af5ff5c1c4d28b6450632f91fd67e60c3a9e3e0baf", "ExifTool 13.59 official Win32 runtime (Bzip2.xs.dll)"],
  ["b2e2b79029be82bbd6ac060dda1dae730e25d1b3c6f29ddd31139174010d1b97", "ExifTool 13.59 official Win32 runtime (Lzma.xs.dll)"],
  ["4b8d56a3c64508d979d74ce28290c1c1fd812091e9f41fb02456fee21f6c9ab2", "ExifTool 13.59 official Win32 runtime (Zlib.xs.dll)"],
  ["97c08cb11b59a3c43ebb096f49cacbf334289db0ee56fe55e6ef9262f9f5a57f", "ExifTool 13.59 official Win32 runtime (CryptX.xs.dll)"],
  ["c1863ed47b5f83e77964e9b2931755a68cea4ffd831ca3d9258c928a087e7d30", "ExifTool 13.59 official Win32 runtime (Cwd.xs.dll)"],
  ["7d5276a41ff053779b864e56b4b5866dba02dc6d206e21699595d5152724aed7", "ExifTool 13.59 official Win32 runtime (Dumper.xs.dll)"],
  ["0f21e148e63f27347471b7698129013268817b99ae715dcf332b6c2067655339", "ExifTool 13.59 official Win32 runtime (MD5.xs.dll)"],
  ["c75446a7c5e9b0d3441de57b3e3c9d914be4ab0842f0dcf1429e45fc829615fe", "ExifTool 13.59 official Win32 runtime (SHA.xs.dll)"],
  ["d9ec8aa90e3ef3994b8bd53060c07f09f5abadcbc124fab5af873779d2575eae", "ExifTool 13.59 official Win32 runtime (Encode.xs.dll)"],
  ["56154b6558ff95253757e83f1bb879a6f073fbb83d2b19bccb17bf803e3f766d", "ExifTool 13.59 official Win32 runtime (Fcntl.xs.dll)"],
  ["e0012e71870d3581b47abfc58636aab527a14b8f293744fb82165f749b56fbaa", "ExifTool 13.59 official Win32 runtime (Glob.xs.dll)"],
  ["a6728b7c7b88f8875140f1b8febc4693e7590d6d1e933d3361520b5dffc9d468", "ExifTool 13.59 official Win32 runtime (Brotli.xs.dll)"],
  ["504a6b67f904d1b2dbf776d130cccbb771f5eb1fdbef7077c2de856010d647a2", "ExifTool 13.59 official Win32 runtime (IO.xs.dll)"],
  ["5bcd87bc182ff6c465400afc5a1930d4d8ba64b1ddb656fca2e323b2cf2a56d3", "ExifTool 13.59 official Win32 runtime (Util.xs.dll)"],
  ["12b8761913cbdcce8cfc12dddc55866b223a3c38581149b42ab596178d7562f8", "ExifTool 13.59 official Win32 runtime (Base64.xs.dll)"],
  ["f025a12eadef0ce40767558dcf88d5b9081ec89f819fcf30921172dd9e53636c", "ExifTool 13.59 official Win32 runtime (FastCalc.xs.dll)"],
  ["1551461991d69a07eb3f7a3bebfbb104a7ae3856d44225d559cae2f598bb58d7", "ExifTool 13.59 official Win32 runtime (GMP.xs.dll)"],
  ["e250ce81332cf7484f374efbb3efba66c87e06b6daf9c48bc9397244561701a8", "ExifTool 13.59 official Win32 runtime (POSIX.xs.dll)"],
  ["db7e0645746f3e1b5940d7ff4685a2d9025e6dc3fe80e8572046c4d1b47e723c", "ExifTool 13.59 official Win32 runtime (scalar.xs.dll)"],
  ["6b8b274f90125eac36384c88365263359085509607229575e26684bc1189e4be", "ExifTool 13.59 official Win32 runtime (Socket.xs.dll)"],
  ["7120c36cffe805f3ad56f7aa630238c9da44747442ee52ac02e1ee49c030920a", "ExifTool 13.59 official Win32 runtime (Storable.xs.dll)"],
  ["d44852ccda0cd4d5c75dd871c811af8b9ec127dfaa1b16941e81c076999f6b84", "ExifTool 13.59 official Win32 runtime (HiRes.xs.dll)"],
  ["f248bd313533f0ed272bc0d5c0fe7f408e521f6c742e5648315665af87e6aa38", "ExifTool 13.59 official Win32 runtime (Piece.xs.dll)"],
  ["fe48e4e0ace0ed30f302236fa9db51f050a9488979bbfb639fb61f57f3752bda", "ExifTool 13.59 official Win32 runtime (LineBreak.xs.dll)"],
  ["c3e28adb18bcf58882375d6e6958d2f6612fa94f7bd7377eabd1fca7496119db", "ExifTool 13.59 official Win32 runtime (API.xs.dll)"],
  ["34bb27448fd132af3fbad20f8af629fc1e9157c62149ec152f67cdce35f7f78e", "ExifTool 13.59 official Win32 runtime (FindFile.xs.dll)"],
  ["6a48676acf0543055dbd9f0525362cd235a0539503e07afdeba887e3c03c2db4", "ExifTool 13.59 official Win32 runtime (Win32.xs.dll)"],
  ["f38093ba9875131b62a1389abe0f034a58efa506eb1e8f290d451512c1d1fa6c", "ExifTool 13.59 official Win32 runtime (File.xs.dll)"],
  ["605e76c19e7324f32042336a5c3b23f6ec202ed38d8c7fb122b60aed1fa15693", "ExifTool 13.59 official Win32 runtime (mro.xs.dll)"],
  ["920496dd9b29c8e4cb057eebe92584776dee4f2a37dc7c4a0fccb37de9c08cf4", "ExifTool 13.59 official Win32 runtime (re.xs.dll)"],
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
