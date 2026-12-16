import path from "node:path";
import type { VirtualFile } from "@/engine/types";

export const IGNORED_LOCKFILE_BASENAMES = new Set([
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "cargo.lock",
  "poetry.lock",
  "composer.lock",
  "go.sum",
  "gemfile.lock",
  "bun.lockb",
  "bun.lock",
]);

export const SHARED_CODE_EXTENSIONS = new Set([
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".vue",
  ".svelte",
  ".astro",
  ".py",
  ".pyw",
  ".rs",
  ".go",
  ".rb",
  ".php",
  ".sh",
  ".bash",
  ".zsh",
  ".ksh",
  ".fish",
  ".ps1",
  ".psm1",
  ".psd1",
  ".bat",
  ".cmd",
  ".vbs",
  ".c",
  ".cc",
  ".cpp",
  ".cxx",
  ".h",
  ".hpp",
  ".cs",
  ".java",
  ".kt",
  ".kts",
  ".gradle",
  ".groovy",
  ".swift",
  ".m",
  ".mm",
  ".lua",
  ".pl",
  ".pm",
  ".r",
  ".jl",
  ".dart",
  ".ex",
  ".exs",
  ".scala",
  ".yml",
  ".yaml",
]);

export const SHARED_CODE_BASENAMES = new Set([
  "makefile",
  "gnumakefile",
  "dockerfile",
  "justfile",
  "rakefile",
  "gemfile",
  "vagrantfile",
  "procfile",
  "cmakelists.txt",
  ".bashrc",
  ".zshrc",
  ".profile",
  ".envrc",
]);

/**
 * Detect executable script Shebang on line 1 (e.g. `#!/bin/bash`, `#!/usr/bin/env python3`, `#!/usr/bin/env node`),
 * ensuring extensionless scripts like `scripts/install` or `bin/run` are ALWAYS scanned by Layer 2.
 */
export function hasExecutableShebang(content?: string): boolean {
  if (!content) return false;
  const trimmedStart = content.replace(/^\uFEFF/, "");
  if (!trimmedStart.startsWith("#!")) return false;
  const firstLineEnd = trimmedStart.indexOf("\n");
  const firstLine = (firstLineEnd >= 0 ? trimmedStart.slice(0, firstLineEnd) : trimmedStart).toLowerCase();
  return /^#!\s*\/\S+/.test(firstLine);
}

/**
 * Unified check across all Layer 2 static scanners for whether a VirtualFile contains executable code/scripts.
 */
export function isScannableCodeOrScript(file: VirtualFile, options?: { includeJson?: boolean }): boolean {
  if (file.isBinary || !file.content) return false;
  const lower = file.path.toLowerCase();
  const baseName = path.basename(lower);

  if (IGNORED_LOCKFILE_BASENAMES.has(baseName) || lower.endsWith(".map")) {
    return false;
  }
  if (SHARED_CODE_BASENAMES.has(baseName) || baseName.startsWith("dockerfile.")) {
    return true;
  }
  if ((lower.startsWith(".git/hooks/") || lower.includes("/.git/hooks/")) && !lower.endsWith(".sample")) {
    return true;
  }

  const ext = path.extname(lower);
  if (SHARED_CODE_EXTENSIONS.has(ext)) {
    return true;
  }
  if (options?.includeJson && ext === ".json") {
    return true;
  }

  return hasExecutableShebang(file.content);
}
