import crypto from "node:crypto";
import path from "node:path";
import zlib from "node:zlib";
import {
  extractTarGzBufferToVirtualRepo,
  MAX_BINARY_SAMPLE_BYTES,
  MAX_FILE_COUNT,
  MAX_TEXT_FILE_BYTES,
  MAX_TOTAL_RAM_BYTES,
  sanitizeTarEntryPath,
} from "@/engine/ingestion/githubTarball";
import { detectBinaryMagic } from "@/engine/layer1/binaryDetector";
import type { RepoMetadata, VirtualFile, VirtualRepo } from "@/engine/types";

const EOCD_SIG = 0x06054b50;
const CDH_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;

function isBufferLikelyBinary(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * Filter out harmless OS metadata & heavy local cache blobs commonly zipped by mistake,
 * while explicitly PRESERVING `.git/config`, `.git/hooks/*`, `.vscode/*`, `.cursor/*`.
 */
function shouldSkipArchiveNoise(relativePath: string): boolean {
  const lower = relativePath.toLowerCase();
  const base = path.basename(lower);
  if (base === ".ds_store" || base === "thumbs.db" || base === "desktop.ini") {
    return true;
  }
  if (
    lower.startsWith("__macosx/") ||
    lower.includes("/__macosx/") ||
    lower.includes("/__pycache__/") ||
    lower.startsWith("__pycache__/") ||
    lower.startsWith(".pytest_cache/") ||
    lower.startsWith(".mypy_cache/") ||
    lower.startsWith(".next/cache/") ||
    lower.includes("/.next/cache/") ||
    lower.startsWith(".git/objects/") ||
    lower.includes("/.git/objects/") ||
    lower.startsWith(".git/logs/") ||
    lower.startsWith(".git/refs/")
  ) {
    return true;
  }
  return false;
}

/**
 * Deprioritize bulky third-party dependency directories (`node_modules/`, `.venv/`, `target/debug/`)
 * so project source & config files are ALWAYS extracted first before hitting file/RAM caps.
 */
function isLowPriorityVendorPath(relativePath: string): boolean {
  const lower = relativePath.toLowerCase();
  return (
    lower.startsWith("node_modules/") ||
    lower.includes("/node_modules/") ||
    lower.startsWith(".venv/") ||
    lower.includes("/.venv/") ||
    lower.startsWith("venv/") ||
    lower.includes("/venv/") ||
    lower.startsWith("target/debug/") ||
    lower.startsWith("target/release/")
  );
}

function inferPrimaryLanguage(files: VirtualFile[]): string {
  const counts = new Map<string, number>();
  const extToLang: Record<string, string> = {
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".py": "Python",
    ".rs": "Rust",
    ".go": "Go",
    ".java": "Java",
    ".kt": "Kotlin",
    ".cs": "C#",
    ".c": "C/C++",
    ".cpp": "C/C++",
    ".cc": "C/C++",
    ".php": "PHP",
    ".rb": "Ruby",
    ".swift": "Swift",
    ".sh": "Shell",
    ".ps1": "PowerShell",
  };

  for (const f of files) {
    if (f.isBinary || isLowPriorityVendorPath(f.path)) continue;
    const ext = path.extname(f.path).toLowerCase();
    const lang = extToLang[ext];
    if (lang) {
      counts.set(lang, (counts.get(lang) ?? 0) + 1);
    }
  }

  let best = "Unknown";
  let bestCount = 0;
  for (const [lang, count] of counts.entries()) {
    if (count > bestCount) {
      best = lang;
      bestCount = count;
    }
  }
  return best;
}

function enrichMetadataFromManifests(metadata: RepoMetadata, files: VirtualFile[]): void {
  const pkgJson = files.find((f) => f.path.toLowerCase() === "package.json" && f.content);
  if (pkgJson?.content) {
    try {
      const parsed = JSON.parse(pkgJson.content) as {
        name?: unknown;
        description?: unknown;
      };
      if (typeof parsed.description === "string" && parsed.description.trim()) {
        metadata.description = parsed.description.trim();
      }
      return;
    } catch {
      // ignore
    }
  }

  const pyProject = files.find((f) => f.path.toLowerCase() === "pyproject.toml" && f.content);
  if (pyProject?.content) {
    const m = /^\s*description\s*=\s*["']([^"']+)["']/m.exec(pyProject.content);
    if (m?.[1]) {
      metadata.description = m[1].trim();
      return;
    }
  }

  const cargoToml = files.find((f) => f.path.toLowerCase() === "cargo.toml" && f.content);
  if (cargoToml?.content) {
    const m = /^\s*description\s*=\s*["']([^"']+)["']/m.exec(cargoToml.content);
    if (m?.[1]) {
      metadata.description = m[1].trim();
    }
  }
}

function buildLocalArchiveMetadata(fileName: string): RepoMetadata {
  const cleanName =
    path
      .basename(fileName)
      .replace(/\.(tar\.gz|tgz|zip)$/i, "")
      .replace(/[^a-zA-Z0-9._-]/g, "-") || "local-archive";

  return {
    owner: "local-upload",
    repo: cleanName,
    fullName: `local/${cleanName}`,
    repoUrl: `local://${fileName}`,
    defaultBranch: "local",
    branch: "local",
    commitSha: "zip-ram",
    primaryLanguage: "Unknown",
    stars: 0,
    forksCount: 0,
    openIssuesCount: 0,
    isFork: false,
    forkModifiedFiles: [],
    description: `Project nén cục bộ (${fileName}) quét trực tiếp trong RAM`,
    topics: [],
  };
}

/**
 * Find End of Central Directory (EOCD) offset in a ZIP buffer with structural validation.
 */
function findZipEocdOffset(buf: Buffer): number {
  const minOffset = Math.max(0, buf.length - 65557);
  for (let offset = buf.length - 22; offset >= minOffset; offset--) {
    if (buf.readUInt32LE(offset) !== EOCD_SIG) continue;
    const cdSize = buf.readUInt32LE(offset + 12);
    const cdOffset = buf.readUInt32LE(offset + 16);
    // Validate Central Directory bounds (or ZIP64 0xFFFFFFFF marker)
    if (cdOffset === 0xffffffff || (cdOffset <= offset && cdOffset + cdSize <= offset)) {
      return offset;
    }
  }
  return -1;
}

/**
 * Pure-Node in-RAM ZIP extractor with Zip Slip, Zip Bomb, Priority Source Ordering,
 * and Encrypted Entry (BIN-002) hardening. Never writes any file to disk.
 */
export function extractZipBufferToVirtualRepo(
  zipBuffer: Buffer,
  fileName: string,
  options: {
    maxTotalBytes?: number;
    maxFiles?: number;
  } = {}
): VirtualRepo {
  const maxTotalBytes = options.maxTotalBytes ?? MAX_TOTAL_RAM_BYTES;
  const maxFiles = options.maxFiles ?? MAX_FILE_COUNT;
  const metadata = buildLocalArchiveMetadata(fileName);
  const warnings: string[] = [];

  if (zipBuffer.length < 22) {
    throw new Error("Tệp ZIP không hợp lệ hoặc bị hỏng (kích thước quá nhỏ).");
  }

  const eocdOffset = findZipEocdOffset(zipBuffer);
  if (eocdOffset < 0) {
    throw new Error("Không tìm thấy cấu trúc Central Directory hợp lệ trong tệp .zip.");
  }

  const cdEntryCount = zipBuffer.readUInt16LE(eocdOffset + 10);
  const cdOffset = zipBuffer.readUInt32LE(eocdOffset + 16);

  if (cdOffset === 0xffffffff || cdEntryCount === 0xffff) {
    throw new Error(
      "Tệp ZIP sử dụng định dạng ZIP64 dung lượng cực lớn vượt ngưỡng quét trên RAM."
    );
  }

  interface RawZipEntry {
    rawName: string;
    flags: number;
    method: number;
    compressedSize: number;
    uncompressedSize: number;
    localHeaderOffset: number;
  }

  const rawEntries: RawZipEntry[] = [];
  let cursor = cdOffset;

  for (let i = 0; i < cdEntryCount; i++) {
    if (cursor + 46 > zipBuffer.length) break;
    if (zipBuffer.readUInt32LE(cursor) !== CDH_SIG) break;

    const flags = zipBuffer.readUInt16LE(cursor + 8);
    const method = zipBuffer.readUInt16LE(cursor + 10);
    const compressedSize = zipBuffer.readUInt32LE(cursor + 20);
    const uncompressedSize = zipBuffer.readUInt32LE(cursor + 24);
    const nameLen = zipBuffer.readUInt16LE(cursor + 28);
    const extraLen = zipBuffer.readUInt16LE(cursor + 30);
    const commentLen = zipBuffer.readUInt16LE(cursor + 32);
    const localHeaderOffset = zipBuffer.readUInt32LE(cursor + 42);

    const rawName = zipBuffer
      .subarray(cursor + 46, cursor + 46 + nameLen)
      .toString("utf8");

    cursor += 46 + nameLen + extraLen + commentLen;

    // Skip directory entries & macOS Finder resource forks
    if (rawName.endsWith("/") || rawName.startsWith("__MACOSX/")) {
      continue;
    }
    rawEntries.push({
      rawName,
      flags,
      method,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
    });
  }

  // Detect if all valid (non-traversal) entries share a single top-level directory (e.g. "my-project/")
  const topSegments = new Set<string>();
  for (const entry of rawEntries) {
    const preCheck = sanitizeTarEntryPath(entry.rawName, false);
    if (!preCheck.ok) continue;
    if (shouldSkipArchiveNoise(preCheck.relativePath)) continue;
    const parts = preCheck.relativePath.split("/").filter(Boolean);
    if (parts.length > 1) {
      topSegments.add(parts[0]);
    } else {
      topSegments.add("__ROOT_FILE__");
    }
  }
  const shouldStripFirst =
    topSegments.size === 1 && !topSegments.has("__ROOT_FILE__");

  // Prioritize project source/config files ahead of bundled node_modules / .venv folders
  const prioritizedEntries = rawEntries
    .map((entry) => {
      const sanitized = sanitizeTarEntryPath(entry.rawName, shouldStripFirst);
      return { entry, sanitized };
    })
    .sort((a, b) => {
      const aLow = a.sanitized.ok && isLowPriorityVendorPath(a.sanitized.relativePath) ? 1 : 0;
      const bLow = b.sanitized.ok && isLowPriorityVendorPath(b.sanitized.relativePath) ? 1 : 0;
      return aLow - bLow;
    });

  const files: VirtualFile[] = [];
  let totalBytes = 0;
  let truncated = false;
  let hasEncryptedEntry = false;
  let skippedVendorCount = 0;

  for (const { entry, sanitized } of prioritizedEntries) {
    if (!sanitized.ok) {
      if (sanitized.reason !== "root-dir") {
        warnings.push(sanitized.reason);
      }
      continue;
    }

    if (shouldSkipArchiveNoise(sanitized.relativePath)) {
      continue;
    }

    // Skip deep node_modules/.venv files when project already has manifests to preserve RAM for source code
    if (isLowPriorityVendorPath(sanitized.relativePath) && files.length >= 300) {
      skippedVendorCount++;
      continue;
    }

    if (files.length >= maxFiles) {
      truncated = true;
      warnings.push(`Đã đạt giới hạn tối đa ${maxFiles} tệp trong bộ nhớ RAM.`);
      break;
    }

    // Encrypted entry detection (Bit 0 of general purpose bit flag)
    if ((entry.flags & 0x01) !== 0) {
      hasEncryptedEntry = true;
      warnings.push(`Tệp nén có đặt mật khẩu bảo vệ: ${sanitized.relativePath}`);
      continue;
    }

    if (entry.localHeaderOffset + 30 > zipBuffer.length) continue;
    if (zipBuffer.readUInt32LE(entry.localHeaderOffset) !== LFH_SIG) continue;

    const lfhNameLen = zipBuffer.readUInt16LE(entry.localHeaderOffset + 26);
    const lfhExtraLen = zipBuffer.readUInt16LE(entry.localHeaderOffset + 28);
    const dataStart = entry.localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
    const dataEnd = dataStart + entry.compressedSize;
    if (dataEnd > zipBuffer.length) continue;

    const compressedData = zipBuffer.subarray(dataStart, dataEnd);
    const remainingBudget = Math.max(0, maxTotalBytes - totalBytes);
    if (remainingBudget === 0 || entry.uncompressedSize > remainingBudget) {
      truncated = true;
      warnings.push(
        `Chặn Zip Bomb: dung lượng giải nén vượt quá trần ${Math.round(
          maxTotalBytes / (1024 * 1024)
        )} MB trên RAM.`
      );
      break;
    }

    let rawData: Buffer;
    try {
      if (entry.method === 0) {
        rawData = Buffer.from(compressedData);
      } else if (entry.method === 8) {
        rawData = zlib.inflateRawSync(compressedData, {
          maxOutputLength: Math.min(remainingBudget, MAX_TEXT_FILE_BYTES + 2 * 1024 * 1024),
        });
      } else {
        warnings.push(
          `Bỏ qua phương thức nén không phổ biến (method=${entry.method}) tại ${sanitized.relativePath}`
        );
        continue;
      }
    } catch {
      truncated = true;
      warnings.push(
        `Không thể bung nén an toàn tệp ${sanitized.relativePath} (có thể vượt giới hạn RAM).`
      );
      continue;
    }

    totalBytes += rawData.length;
    const magicInfo = detectBinaryMagic(rawData);
    const binary = magicInfo.isBinary || isBufferLikelyBinary(rawData);
    const fullSha256 = binary
      ? crypto.createHash("sha256").update(rawData).digest("hex")
      : undefined;
    const keptBuf = binary
      ? rawData.subarray(0, MAX_BINARY_SAMPLE_BYTES)
      : rawData.subarray(0, MAX_TEXT_FILE_BYTES);

    files.push({
      path: sanitized.relativePath,
      sizeBytes: rawData.length,
      isBinary: binary,
      buffer: keptBuf,
      sha256: fullSha256,
      content:
        !binary && rawData.length <= MAX_TEXT_FILE_BYTES ? keptBuf.toString("utf8") : undefined,
      magicType: magicInfo.magicType ?? (binary ? "unknown-binary" : undefined),
      isEncryptedArchive: magicInfo.isEncryptedArchive || undefined,
    });
  }

  if (skippedVendorCount > 0) {
    warnings.push(
      `Đã ưu tiên toàn bộ mã nguồn chính và bỏ qua ${skippedVendorCount} tệp phụ trong node_modules/.venv (thư viện vẫn được kiểm tra qua lockfile & OSV.dev).`
    );
  }

  if (hasEncryptedEntry) {
    files.unshift({
      path: path.basename(fileName),
      sizeBytes: zipBuffer.length,
      isBinary: true,
      buffer: zipBuffer.subarray(0, MAX_BINARY_SAMPLE_BYTES),
      magicType: "archive-zip",
      isEncryptedArchive: true,
    });
  }

  metadata.primaryLanguage = inferPrimaryLanguage(files);
  enrichMetadataFromManifests(metadata, files);

  return {
    metadata,
    files,
    totalBytes,
    truncated,
    warnings,
  };
}

/**
 * Unified local archive reader for .zip, .tar.gz, and .tgz buffers (100% in RAM).
 */
export async function readLocalArchiveBufferToVirtualRepo(
  buffer: Buffer,
  fileName: string
): Promise<VirtualRepo> {
  const lower = fileName.toLowerCase();

  // Detect by magic bytes (PK\x03\x04 or empty ZIP PK\x05\x06) or file extension
  const isZipMagic =
    buffer.length >= 4 &&
    buffer[0] === 0x50 &&
    buffer[1] === 0x4b &&
    ((buffer[2] === 0x03 && buffer[3] === 0x04) || (buffer[2] === 0x05 && buffer[3] === 0x06));
  const isZip = isZipMagic || lower.endsWith(".zip");
  const isGzip =
    !isZipMagic &&
    (lower.endsWith(".tar.gz") ||
      lower.endsWith(".tgz") ||
      (buffer.length >= 2 && buffer[0] === 0x1f && buffer[1] === 0x8b));

  if (isZip) {
    return extractZipBufferToVirtualRepo(buffer, fileName);
  }

  if (isGzip) {
    const metadata = buildLocalArchiveMetadata(fileName);
    const repo = await extractTarGzBufferToVirtualRepo(buffer, metadata, {
      stripFirstSegment: false,
    });
    repo.files = repo.files.filter((f) => !shouldSkipArchiveNoise(f.path));
    // Strip common root folder if all extracted entries share one prefix
    const topSegments = new Set(
      repo.files.map((f) => {
        const parts = f.path.split("/");
        return parts.length > 1 ? parts[0] : "__ROOT__";
      })
    );
    if (topSegments.size === 1 && !topSegments.has("__ROOT__")) {
      const prefix = `${Array.from(topSegments)[0]}/`;
      for (const f of repo.files) {
        if (f.path.startsWith(prefix)) {
          f.path = f.path.slice(prefix.length);
        }
      }
    }
    repo.metadata.primaryLanguage = inferPrimaryLanguage(repo.files);
    enrichMetadataFromManifests(repo.metadata, repo.files);
    return repo;
  }

  throw new Error(
    "Định dạng tệp không được hỗ trợ. Vui lòng tải lên tệp project nén .zip, .tar.gz hoặc .tgz."
  );
}
