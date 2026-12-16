import path from "node:path";
import {
  DISGUISED_NON_EXECUTABLE_EXTENSIONS,
  SUSPICIOUS_COMMITTED_BINARY_EXTENSIONS,
} from "@/config/allowlists";
import {
  createRawFinding,
  type BinaryMagicType,
  type RawFinding,
  type VirtualRepo,
} from "@/engine/types";

/**
 * Inspect first bytes (Magic Bytes) of a buffer without trusting file extensions.
 */
export function detectBinaryMagic(buf: Buffer): {
  magicType?: BinaryMagicType;
  isBinary: boolean;
  isEncryptedArchive: boolean;
} {
  if (buf.length === 0) {
    return { isBinary: false, isEncryptedArchive: false };
  }

  // Windows PE ("MZ")
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    // Verify PE header signature if buffer is large enough to avoid false positives on text starting with "MZ"
    if (buf.length >= 64) {
      const peOffset = buf.readUInt32LE(60);
      if (
        peOffset > 0 &&
        peOffset + 4 <= buf.length &&
        buf[peOffset] === 0x50 &&
        buf[peOffset + 1] === 0x45 &&
        buf[peOffset + 2] === 0x00 &&
        buf[peOffset + 3] === 0x00
      ) {
        return { magicType: "pe-windows", isBinary: true, isEncryptedArchive: false };
      }
    }
    // Check if it looks non-textual (contains NUL bytes early)
    if (hasEarlyNullBytes(buf)) {
      return { magicType: "pe-windows", isBinary: true, isEncryptedArchive: false };
    }
  }

  // Linux ELF (0x7F 'E' 'L' 'F')
  if (
    buf.length >= 4 &&
    buf[0] === 0x7f &&
    buf[1] === 0x45 &&
    buf[2] === 0x4c &&
    buf[3] === 0x46
  ) {
    return { magicType: "elf-linux", isBinary: true, isEncryptedArchive: false };
  }

  // macOS Mach-O (32/64-bit little/big endian & Universal Fat binary)
  if (buf.length >= 4) {
    const magic = buf.readUInt32BE(0);
    if (
      magic === 0xfeedface ||
      magic === 0xfeedfacf ||
      magic === 0xcefaedfe ||
      magic === 0xcffaedfe
    ) {
      return { magicType: "macho-macos", isBinary: true, isEncryptedArchive: false };
    }
    if (magic === 0xcafebabe) {
      // Distinguish Java .class (minor/major version >= 45 at bytes 6-7) from Mach-O Fat binary (nfat_arch < 20)
      if (buf.length >= 8) {
        const val = buf.readUInt32BE(4);
        if (val > 0 && val <= 20) {
          return { magicType: "macho-macos", isBinary: true, isEncryptedArchive: false };
        }
        return { magicType: "java-class", isBinary: true, isEncryptedArchive: false };
      }
    }
  }

  // ZIP / JAR (PK\x03\x04)
  if (
    buf.length >= 4 &&
    buf[0] === 0x50 &&
    buf[1] === 0x4b &&
    buf[2] === 0x03 &&
    buf[3] === 0x04
  ) {
    const isEncrypted = buf.length >= 8 ? (buf.readUInt16LE(6) & 0x0001) !== 0 : false;
    return {
      magicType: "archive-zip",
      isBinary: true,
      isEncryptedArchive: isEncrypted,
    };
  }

  // 7-Zip (37 7A BC AF 27 1C)
  if (
    buf.length >= 6 &&
    buf[0] === 0x37 &&
    buf[1] === 0x7a &&
    buf[2] === 0xbc &&
    buf[3] === 0xaf &&
    buf[4] === 0x27 &&
    buf[5] === 0x1c
  ) {
    // 7z encrypted header marker (kEncodedHeader 0x17 or AES property 0x06 F1 07 01)
    const isEncrypted = buf.includes(Buffer.from([0x06, 0xf1, 0x07, 0x01]));
    return {
      magicType: "archive-7z",
      isBinary: true,
      isEncryptedArchive: isEncrypted,
    };
  }

  // RAR ("Rar!\x1A\x07")
  if (
    buf.length >= 7 &&
    buf[0] === 0x52 &&
    buf[1] === 0x61 &&
    buf[2] === 0x72 &&
    buf[3] === 0x21 &&
    buf[4] === 0x1a &&
    buf[5] === 0x07
  ) {
    return { magicType: "archive-rar", isBinary: true, isEncryptedArchive: false };
  }

  // Common media images (PNG, JPEG, GIF, WebP)
  if (
    (buf.length >= 4 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) ||
    (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) ||
    (buf.length >= 4 && buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38) ||
    (buf.length >= 12 &&
      buf.subarray(0, 4).toString("ascii") === "RIFF" &&
      buf.subarray(8, 12).toString("ascii") === "WEBP")
  ) {
    return { magicType: "media-image", isBinary: true, isEncryptedArchive: false };
  }

  // Fonts (WOFF, WOFF2, TTF, OTF)
  if (buf.length >= 4) {
    const ascii4 = buf.subarray(0, 4).toString("ascii");
    if (
      ascii4 === "wOFF" ||
      ascii4 === "wOF2" ||
      ascii4 === "OTTO" ||
      (buf[0] === 0x00 && buf[1] === 0x01 && buf[2] === 0x00 && buf[3] === 0x00)
    ) {
      return { magicType: "font", isBinary: true, isEncryptedArchive: false };
    }
  }

  if (hasEarlyNullBytes(buf)) {
    return { magicType: "unknown-binary", isBinary: true, isEncryptedArchive: false };
  }

  return { isBinary: false, isEncryptedArchive: false };
}

function hasEarlyNullBytes(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0x00) return true;
  }
  return false;
}

function isExecutableMagic(magic?: BinaryMagicType): boolean {
  return (
    magic === "pe-windows" ||
    magic === "elf-linux" ||
    magic === "macho-macos" ||
    magic === "pyc-python" ||
    magic === "java-class"
  );
}

/**
 * Layer 1 Binary & Archive Detector (BIN-001, BIN-002)
 */
export function scanBinariesAndArchives(repo: VirtualRepo): RawFinding[] {
  const findings: RawFinding[] = [];

  const readmeFile = repo.files.find(
    (f) => f.path.toLowerCase() === "readme.md" || f.path.toLowerCase() === "readme"
  );
  const readmeHasPasswordLure = readmeFile?.content
    ? /\b(password|pass\s*:|mật\s*khẩu|unzip\s+-P|7z\s+x\s+-p)\b/i.test(readmeFile.content)
    : false;

  for (const file of repo.files) {
    const ext = path.extname(file.path).toLowerCase();
    const baseName = path.basename(file.path).toLowerCase();
    const magic = file.magicType;

    // BIN-001 (CRITICAL): Executable binary disguised with image/text/config extension!
    if (isExecutableMagic(magic) && DISGUISED_NON_EXECUTABLE_EXTENSIONS.has(ext)) {
      findings.push(
        createRawFinding({
          ruleId: "BIN-001",
          severity: "critical",
          layer: 1,
          weight: 92,
          isHardFloor: true,
          title: `Tệp thực thi (${magic}) đội lốt định dạng "${ext}"`,
          file: file.path,
          line: 1,
          tag: "Disguised Executable",
          code: [
            {
              num: 1,
              text: `[Magic Bytes: ${file.buffer.subarray(0, 8).toString("hex").toUpperCase()}] -> Thực chất là tệp nhị phân ${magic} (${file.sizeBytes} bytes)`,
              highlight: "critical",
              xrayBadge: { label: `Spoofed ${ext}`, tone: "critical" },
            },
          ],
          decoded: `Phát hiện chữ ký nhị phân ${magic} ẩn dưới phần mở rộng giả mạo "${ext}".`,
          reason:
            "[Rule BIN-001] Kẻ tấn công thường đổi đuôi tệp thực thi (.exe/ELF/Mach-O) thành .png/.txt/.dat để qua mặt người xem trên GitHub rồi dùng script nạp chạy ngầm.",
        })
      );
      continue;
    }

    // BIN-001 (HIGH): Unverified precompiled binary committed to source repo
    const isBenignGradleWrapper =
      baseName === "gradle-wrapper.jar" &&
      file.path.toLowerCase().includes("gradle/wrapper/gradle-wrapper.jar");

    if (
      !isBenignGradleWrapper &&
      (isExecutableMagic(magic) || SUSPICIOUS_COMMITTED_BINARY_EXTENSIONS.has(ext))
    ) {
      // Avoid flagging tiny .bin test fixtures unless magic bytes confirm executable
      if (ext === ".bin" && !isExecutableMagic(magic)) {
        continue;
      }

      // Standalone helper binary under bin/ or tools/ without suspicious Windows/addon extension or fork injection
      // is graded MEDIUM (+45, matching SCAN_RULES_SPEC.md baseline) so developer release helpers like Sparkle's
      // `bin/sign_update` trigger an honest "review before running" caution rather than a HIGH malware alarm.
      const lowerPath = file.path.toLowerCase();
      const isStandardHelperBinDir =
        !file.isForkModified &&
        ext === "" &&
        (lowerPath.startsWith("bin/") || lowerPath.startsWith("tools/") || lowerPath.includes("/bin/"));
      const binSeverity = isStandardHelperBinDir ? "medium" : "high";
      const binWeight = isStandardHelperBinDir ? 45 : 60;

      findings.push(
        createRawFinding({
          ruleId: "BIN-001",
          severity: binSeverity,
          layer: 1,
          weight: binWeight,
          title: `Tệp nhị phân biên dịch sẵn không có mã nguồn kiểm chứng (${magic ?? ext})`,
          file: file.path,
          line: 1,
          tag: "Precompiled Binary",
          code: [
            {
              num: 1,
              text: `[Binary File] ${file.path} (${file.sizeBytes} bytes, magic: ${magic ?? "unknown"})`,
              highlight: binSeverity,
              xrayBadge: { label: "Unverified Binary", tone: "warning" },
            },
          ],
          decoded: `Tệp nhị phân biên dịch sẵn ${file.path} (${magic ?? ext}), không thể kiểm chứng hành vi chỉ bằng đọc mã nguồn.`,
          reason:
            "[Rule BIN-001] Kho mã nguồn đính kèm trực tiếp tệp thực thi đã biên dịch sẵn. Hãy kiểm tra nguồn gốc tệp này (ví dụ công cụ ký bản phát hành hợp lệ hay binary lạ) trước khi chạy trực tiếp.",
        })
      );
      continue;
    }

    // BIN-002 (HIGH): Password-protected archive lure
    if (
      file.isEncryptedArchive &&
      (magic === "archive-zip" || magic === "archive-7z" || magic === "archive-rar")
    ) {
      const weight = readmeHasPasswordLure ? 85 : 78;
      const severity = readmeHasPasswordLure ? "critical" : "high";
      findings.push(
        createRawFinding({
          ruleId: "BIN-002",
          severity,
          layer: 1,
          weight,
          title: readmeHasPasswordLure
            ? "Tệp nén đặt mật khẩu kết hợp hướng dẫn giải nén trong README"
            : "Phát hiện tệp nén được mã hóa mật khẩu trong repository",
          file: file.path,
          line: 1,
          tag: "Encrypted Archive",
          code: [
            {
              num: 1,
              text: `[Encrypted ${magic}] ${file.path} (${file.sizeBytes} bytes) — Cờ mã hóa mật khẩu đang bật`,
              highlight: severity === "critical" ? "critical" : "high",
              xrayBadge: { label: "Password Protected", tone: "critical" },
            },
          ],
          decoded: `Kho lưu trữ ${file.path} bật cờ mã hóa mật khẩu nên các trình quét tĩnh không thể đọc nội dung bên trong.`,
          reason:
            "[Rule BIN-002] Thủ thuật nén mã độc kèm mật khẩu (như 'infected' hoặc '1234' ghi trong README) nhằm né tránh bộ quét mã độc tự động của GitHub và trình diệt virus.",
        })
      );
    }
  }

  return findings;
}
