import crypto from "node:crypto";
import { Readable } from "node:stream";
import zlib from "node:zlib";
import tar from "tar-stream";
import { detectBinaryMagic } from "@/engine/layer1/binaryDetector";
import type { RepoMetadata, VirtualFile, VirtualRepo } from "@/engine/types";

/**
 * Scanner Hardening Limits (SCAN_RULES_SPEC.md Invariant 1)
 */
export const MAX_TOTAL_RAM_BYTES = 150 * 1024 * 1024; // 150 MB total cap
export const MAX_TEXT_FILE_BYTES = 5 * 1024 * 1024; // 5 MB max text file
export const MAX_BINARY_SAMPLE_BYTES = 64 * 1024; // 64 KB sample for binary magic & zip headers
export const MAX_FILE_COUNT = 4000;

/**
 * Normalize tar path, strip top-level GitHub prefix ("owner-repo-sha/"),
 * and reject Tar Slip traversal ("../", leading "/", NUL bytes).
 */
export function sanitizeTarEntryPath(
  rawName: string,
  stripFirstSegment = true
): { ok: true; relativePath: string } | { ok: false; reason: string } {
  if (!rawName || rawName.includes("\0")) {
    return { ok: false, reason: "Đường dẫn chứa ký tự NUL không hợp lệ" };
  }

  const normalized = rawName.replace(/\\/g, "/").replace(/^\.\//, "");
  if (normalized.startsWith("/")) {
    return { ok: false, reason: `Chặn đường dẫn tuyệt đối (Tar Slip): ${rawName}` };
  }

  const rawParts = normalized.split("/").filter((seg) => seg.length > 0 && seg !== ".");
  if (rawParts.some((seg) => seg === "..")) {
    return { ok: false, reason: `Chặn đường dẫn vượt cấp '../' (Tar Slip): ${rawName}` };
  }

  const parts = stripFirstSegment ? rawParts.slice(1) : rawParts;
  if (parts.length === 0) {
    return { ok: false, reason: "root-dir" };
  }

  return { ok: true, relativePath: parts.join("/") };
}

/**
 * Extract a .tar.gz Buffer completely in RAM (Zero-Clone, Zero disk writes).
 * Exported directly for unit testing Zip Bomb / Tar Slip / Symlink protection.
 */
export async function extractTarGzBufferToVirtualRepo(
  tarGzBuffer: Buffer,
  metadata: RepoMetadata,
  options: {
    stripFirstSegment?: boolean;
    maxTotalBytes?: number;
    maxFiles?: number;
  } = {}
): Promise<VirtualRepo> {
  const stripFirstSegment = options.stripFirstSegment ?? true;
  const maxTotalBytes = options.maxTotalBytes ?? MAX_TOTAL_RAM_BYTES;
  const maxFiles = options.maxFiles ?? MAX_FILE_COUNT;

  const files: VirtualFile[] = [];
  const warnings: string[] = [];
  const forkModifiedSet = new Set(metadata.forkModifiedFiles);

  let totalBytes = 0;
  let truncated = false;

  await new Promise<void>((resolve, reject) => {
    const gunzip = zlib.createGunzip({
      maxOutputLength: maxTotalBytes + 16 * 1024 * 1024, // hard gunzip decompression cap
    });
    const extract = tar.extract();

    let settled = false;
    const finishError = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    const finishOk = () => {
      if (settled) return;
      settled = true;
      resolve();
    };

    extract.on("entry", (header, stream, next) => {
      // Ignore symlinks & hardlinks to prevent path escape
      if (header.type === "symlink" || header.type === "link") {
        if (header.linkname?.includes("..") || header.linkname?.startsWith("/")) {
          warnings.push(
            `Đã vô hiệu hóa symlink đáng ngờ: ${header.name} -> ${header.linkname}`
          );
        }
        stream.resume();
        next();
        return;
      }

      if (header.type !== "file") {
        stream.resume();
        next();
        return;
      }

      const pathCheck = sanitizeTarEntryPath(header.name, stripFirstSegment);
      if (!pathCheck.ok) {
        if (pathCheck.reason !== "root-dir") {
          warnings.push(pathCheck.reason);
        }
        stream.resume();
        next();
        return;
      }

      const relativePath = pathCheck.relativePath;

      // Skip heavy dependency folders if accidentally committed, BUT NEVER skip .git/hooks, .git/config or dist/test!
      if (
        relativePath.startsWith("node_modules/") ||
        relativePath.includes("/node_modules/") ||
        (relativePath.startsWith(".git/") &&
          !relativePath.startsWith(".git/hooks/") &&
          relativePath !== ".git/config")
      ) {
        stream.resume();
        next();
        return;
      }

      if (files.length >= maxFiles || totalBytes >= maxTotalBytes) {
        if (!truncated) {
          truncated = true;
          warnings.push(
            `Repository vượt ngưỡng giới hạn RAM (${Math.round(
              maxTotalBytes / (1024 * 1024)
            )} MB hoặc ${maxFiles} tệp) — đã kích hoạt bảo vệ chống Zip Bomb.`
          );
        }
        stream.resume();
        next();
        return;
      }

      const chunks: Buffer[] = [];
      const sha256Hasher = crypto.createHash("sha256");
      let fileSize = 0;
      let capturedBytes = 0;
      const maxCapture = MAX_TEXT_FILE_BYTES;

      stream.on("data", (rawChunk: unknown) => {
        const chunk = Buffer.isBuffer(rawChunk)
          ? rawChunk
          : Buffer.from(rawChunk as Uint8Array);
        sha256Hasher.update(chunk);
        fileSize += chunk.length;
        if (capturedBytes < maxCapture) {
          const remaining = maxCapture - capturedBytes;
          chunks.push(chunk.length <= remaining ? chunk : chunk.subarray(0, remaining));
          capturedBytes += Math.min(chunk.length, remaining);
        }
      });

      stream.on("end", () => {
        const rawBuf = Buffer.concat(chunks);
        const fullSha256 = sha256Hasher.digest("hex");
        const magicInfo = detectBinaryMagic(rawBuf);

        const storedBuf = magicInfo.isBinary
          ? rawBuf.subarray(0, MAX_BINARY_SAMPLE_BYTES)
          : rawBuf;

        totalBytes += storedBuf.length;

        const virtualFile: VirtualFile = {
          path: relativePath,
          sizeBytes: fileSize,
          isBinary: magicInfo.isBinary,
          buffer: storedBuf,
          sha256: fullSha256,
          magicType: magicInfo.magicType,
          isEncryptedArchive: magicInfo.isEncryptedArchive,
          isForkModified: forkModifiedSet.has(relativePath),
        };

        if (!magicInfo.isBinary && fileSize <= MAX_TEXT_FILE_BYTES) {
          virtualFile.content = storedBuf.toString("utf8");
        }

        files.push(virtualFile);
        next();
      });

      stream.on("error", (err) => {
        warnings.push(`Lỗi đọc tệp ${relativePath}: ${err.message}`);
        next();
      });
    });

    extract.on("finish", finishOk);
    extract.on("error", finishError);
    gunzip.on("error", (err) => {
      // Handle maxOutputLength exceeded gracefully as Zip Bomb protection
      if (err.message.toLowerCase().includes("maxoutputlength")) {
        truncated = true;
        warnings.push("Đã chặn luồng giải nén vượt quá giới hạn bảo vệ Zip Bomb.");
        finishOk();
        return;
      }
      finishError(err);
    });

    Readable.from(tarGzBuffer).pipe(gunzip).pipe(extract);
  });

  return {
    metadata,
    files,
    totalBytes,
    truncated,
    warnings,
  };
}

/**
 * Download GitHub repository tarball directly into RAM and build a VirtualRepo.
 * Zero files are written to disk and `git clone` is NEVER invoked.
 */
export async function fetchGitHubRepoInMemory(
  metadata: RepoMetadata,
  githubToken?: string
): Promise<VirtualRepo> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "PoCheck-ZeroClone-Auditor/1.0",
  };
  if (githubToken?.trim()) {
    headers.Authorization = `Bearer ${githubToken.trim()}`;
  }

  const tarballUrl = `https://api.github.com/repos/${encodeURIComponent(
    metadata.owner
  )}/${encodeURIComponent(metadata.repo)}/tarball/${encodeURIComponent(metadata.branch)}`;

  let res = await fetch(tarballUrl, {
    headers,
    redirect: "follow",
    cache: "no-store",
  });

  // Graceful fallback to repo's actual defaultBranch if user left "main" in branch input on a "master"/"v3" repo
  if (!res.ok && res.status === 404 && metadata.defaultBranch && metadata.branch !== metadata.defaultBranch) {
    metadata.branch = metadata.defaultBranch;
    const fallbackUrl = `https://api.github.com/repos/${encodeURIComponent(
      metadata.owner
    )}/${encodeURIComponent(metadata.repo)}/tarball/${encodeURIComponent(metadata.defaultBranch)}`;
    res = await fetch(fallbackUrl, {
      headers,
      redirect: "follow",
      cache: "no-store",
    });
  }

  if (!res.ok) {
    throw new Error(
      `Không thể tải gói archive từ GitHub cho nhánh "${metadata.branch}" (HTTP ${res.status}).`
    );
  }

  const contentLength = Number(res.headers.get("content-length") || "0");
  if (contentLength > MAX_TOTAL_RAM_BYTES) {
    throw new Error(
      `Gói archive vượt quá giới hạn an toàn ${Math.round(
        MAX_TOTAL_RAM_BYTES / (1024 * 1024)
      )} MB trên RAM.`
    );
  }

  const arrayBuffer = await res.arrayBuffer();
  const tarGzBuffer = Buffer.from(arrayBuffer);

  return extractTarGzBufferToVirtualRepo(tarGzBuffer, metadata, {
    stripFirstSegment: true,
  });
}
