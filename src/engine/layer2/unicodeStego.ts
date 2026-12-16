import path from "node:path";
import type { CodeLine } from "@/types/scan";
import {
  buildCodeSnippet,
  createRawFinding,
  type RawFinding,
  type VirtualRepo,
} from "@/engine/types";

const CODE_EXTENSIONS = new Set([
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".py",
  ".pyw",
  ".rs",
  ".go",
  ".rb",
  ".php",
  ".sh",
  ".bash",
  ".zsh",
  ".ps1",
  ".psm1",
  ".bat",
  ".cmd",
  ".c",
  ".cc",
  ".cpp",
  ".h",
  ".hpp",
  ".cs",
  ".java",
  ".kt",
  ".swift",
  ".lua",
  ".pl",
  ".json",
]);

/**
 * Check if a code point is a Variation Selector (GlassWorm range) or Unicode Tag
 */
function isVariationOrTagCodePoint(cp: number): boolean {
  return (
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    (cp >= 0xe0100 && cp <= 0xe01ef) ||
    (cp >= 0xe0000 && cp <= 0xe007f)
  );
}

/**
 * Check if a code point is a BiDi control character (CVE-2021-42574 Trojan Source)
 */
function isBidiControl(cp: number): boolean {
  return (
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069) ||
    cp === 0x061c
  );
}

/**
 * Heuristic check whether preceding code point is an Emoji base that legitimately takes 1 U+FE0F/U+FE0E selector.
 */
function isLikelyEmojiBase(cp: number): boolean {
  return (
    (cp >= 0x2300 && cp <= 0x27bf) ||
    (cp >= 0x2b00 && cp <= 0x2bff) ||
    (cp >= 0x1f000 && cp <= 0x1faff) ||
    cp === 0x00a9 ||
    cp === 0x00ae ||
    cp === 0x203c ||
    cp === 0x2049 ||
    cp === 0x2122 ||
    cp === 0x2139
  );
}

function isLocaleOrDocFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  return (
    lower.includes("/locales/") ||
    lower.startsWith("locales/") ||
    lower.includes("/i18n/") ||
    lower.startsWith("i18n/") ||
    lower.endsWith(".po") ||
    lower.endsWith(".pot") ||
    lower.endsWith(".md") ||
    lower.endsWith(".txt")
  );
}

/**
 * Scan line for GlassWorm variation selector clusters (>= 3 consecutive invisible selectors
 * or >= 6 isolated non-emoji selectors on one line).
 * Allows a single U+FE0E/U+FE0F immediately after a valid Emoji (Zero False Positives on ✨⚠️❤️).
 */
function detectGlassWormOnLine(line: string): {
  suspiciousCount: number;
  maxCluster: number;
  firstIndex: number;
} {
  let maxCluster = 0;
  let currentCluster = 0;
  let suspiciousCount = 0;
  let firstIndex = -1;
  let prevCp = 0;

  let i = 0;
  while (i < line.length) {
    const cp = line.codePointAt(i) ?? 0;
    const step = cp > 0xffff ? 2 : 1;

    if (isVariationOrTagCodePoint(cp)) {
      // Check if this is a single legitimate emoji presentation selector (U+FE0E / U+FE0F)
      const nextCp = i + step < line.length ? (line.codePointAt(i + step) ?? 0) : 0;
      const isSingleEmojiVariant =
        (cp === 0xfe0e || cp === 0xfe0f) &&
        currentCluster === 0 &&
        !isVariationOrTagCodePoint(nextCp) &&
        isLikelyEmojiBase(prevCp);

      if (!isSingleEmojiVariant) {
        if (firstIndex === -1) firstIndex = i;
        currentCluster += 1;
        suspiciousCount += 1;
        if (currentCluster > maxCluster) maxCluster = currentCluster;
      }
    } else {
      currentCluster = 0;
    }

    prevCp = cp;
    i += step;
  }

  return { suspiciousCount, maxCluster, firstIndex };
}

/**
 * Strip invisible Variation/Tag/BiDi chars for readable preview while annotating where they were.
 */
function stripInvisibleChars(line: string): string {
  let out = "";
  let i = 0;
  while (i < line.length) {
    const cp = line.codePointAt(i) ?? 0;
    const step = cp > 0xffff ? 2 : 1;
    if (!isVariationOrTagCodePoint(cp) && !isBidiControl(cp)) {
      out += line.slice(i, i + step);
    }
    i += step;
  }
  return out;
}

const OFF_SCREEN_EXEC_TAIL_RE =
  /([;,]?\s*(eval|exec|Function|import\s+|from\s+\S+\s+import|require\s*\(|fetch\s*\(|subprocess|os\.system|zlib\.|base64\.|atob\s*\(|Buffer\.from|requests\.|urllib|curl\s+|wget\s+|_0x[a-f0-9]{3,}))/i;

/**
 * Mixed-script homoglyph identifier: ASCII Latin mixed with Cyrillic or Greek in the same word.
 */
const HOMOGLYPH_IDENT_RE =
  /\b(?:[A-Za-z_]+[\u0400-\u04FF\u0370-\u03FF][A-Za-z0-9_\u0400-\u04FF\u0370-\u03FF]*|[\u0400-\u04FF\u0370-\u03FF]+[A-Za-z][A-Za-z0-9_\u0400-\u04FF\u0370-\u03FF]*)\b/;

/**
 * Layer 2 Invisible Code, Steganography & Off-Screen Padding Scanner (OBF-001, OBF-002, OBF-003)
 */
export function scanUnicodeAndWhitespace(repo: VirtualRepo): RawFinding[] {
  const findings: RawFinding[] = [];

  for (const file of repo.files) {
    if (file.isBinary || !file.content) continue;
    const ext = path.extname(file.path).toLowerCase();
    const isCodeFile = CODE_EXTENSIONS.has(ext);
    const isLocaleDoc = isLocaleOrDocFile(file.path);
    const content = file.content;
    const lines = content.split(/\r?\n/);

    let reportedObf001 = false;
    let reportedObf002 = false;
    let reportedObf003 = false;

    const hasCodePointDecoder = /\b(codePointAt|fromCodePoint|charCodeAt)\b/.test(content);

    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      const lineNum = idx + 1;

      // ---------------------------------------------------------
      // OBF-001: GlassWorm Unicode Variation Selector / Tag Steganography
      // ---------------------------------------------------------
      if (!reportedObf001 && line.length > 0) {
        const gw = detectGlassWormOnLine(line);
        if (gw.maxCluster >= 3 || gw.suspiciousCount >= 6) {
          reportedObf001 = true;
          const visibleClean = stripInvisibleChars(line).trim();
          const xraySnippet: CodeLine[] = buildCodeSnippet(content, lineNum, "critical", {
            label: `GlassWorm: ${gw.suspiciousCount} ký tự tàng hình`,
            tone: "critical",
          }).map((cl) =>
            cl.num === lineNum
              ? {
                  ...cl,
                  text: `${visibleClean.slice(0, 80)} [··· ${gw.suspiciousCount} UNICODE VARIATION/TAG ẨN ···]`,
                }
              : cl
          );

          findings.push(
            createRawFinding({
              ruleId: "OBF-001",
              severity: "critical",
              layer: 2,
              weight: 95,
              isHardFloor: true,
              title: hasCodePointDecoder
                ? `Phát hiện kỹ thuật giấu payload GlassWorm (${gw.suspiciousCount} ký tự Unicode tàng hình + bộ giải mã codePointAt)`
                : `Phát hiện cụm ${gw.suspiciousCount} ký tự Unicode Variation Selectors / Tags tàng hình`,
              file: file.path,
              line: lineNum,
              column: gw.firstIndex + 1,
              tag: "GlassWorm Stego",
              code: xraySnippet,
              decoded: `Phát hiện chuỗi ${gw.suspiciousCount} ký tự tàng hình (cụm dài nhất: ${gw.maxCluster}) thuộc dải U+FE00–FE0F / U+E0100–E01EF / U+E0000–E007F ẩn trong mã nguồn.`,
              reason:
                "[Rule OBF-001] Chiến dịch GlassWorm (2025–2026) nhúng toàn bộ mã độc bằng ký tự Unicode Variation Selectors hoàn toàn vô hình trên GitHub và VS Code, rồi giải mã lúc chạy bằng codePointAt() + eval().",
            })
          );
        }
      }

      // ---------------------------------------------------------
      // OBF-002: Trojan Source BiDi & Mixed-Script Homoglyph Identifiers
      // ---------------------------------------------------------
      if (!reportedObf002 && isCodeFile && !isLocaleDoc) {
        let bidiFoundCol = -1;
        for (let i = 0; i < line.length; i++) {
          const cp = line.codePointAt(i) ?? 0;
          if (isBidiControl(cp)) {
            bidiFoundCol = i + 1;
            break;
          }
          if (cp > 0xffff) i++;
        }

        if (bidiFoundCol !== -1) {
          reportedObf002 = true;
          findings.push(
            createRawFinding({
              ruleId: "OBF-002",
              severity: "critical",
              layer: 2,
              weight: 90,
              isHardFloor: true,
              title: "Phát hiện ký tự điều khiển hướng hai chiều BiDi (Trojan Source CVE-2021-42574)",
              file: file.path,
              line: lineNum,
              column: bidiFoundCol,
              tag: "Trojan Source BiDi",
              code: buildCodeSnippet(content, lineNum, "critical", {
                label: `BiDi Control @ Cột ${bidiFoundCol}`,
                tone: "critical",
              }),
              decoded: `Ký tự điều khiển BiDi tàng hình tại dòng ${lineNum}, cột ${bidiFoundCol} làm đảo ngược thứ tự hiển thị câu lệnh code so với trình biên dịch.`,
              reason:
                "[Rule OBF-002] Kỹ thuật Trojan Source (CVE-2021-42574) đánh lừa mắt người đọc rằng đoạn mã độc nằm trong chú thích (comment), trong khi trình biên dịch vẫn thực thi nó.",
            })
          );
        } else if (ext !== ".json") {
          // Check Homoglyph identifiers outside comments and string literals (best-effort strip quotes/comments)
          const strippedCode = line
            .replace(/\/\/.*$/, "")
            .replace(/#.*$/, "")
            .replace(/(["'`])(?:\\.|(?!\1).)*\1/g, '""');
          const homoMatch = HOMOGLYPH_IDENT_RE.exec(strippedCode);
          if (homoMatch) {
            reportedObf002 = true;
            findings.push(
              createRawFinding({
                ruleId: "OBF-002",
                severity: "high",
                layer: 2,
                weight: 78,
                title: `Phát hiện tên định danh pha trộn ký tự đồng hình Homoglyph ("${homoMatch[0]}")`,
                file: file.path,
                line: lineNum,
                column: homoMatch.index + 1,
                tag: "Homoglyph Identifier",
                code: buildCodeSnippet(content, lineNum, "high", {
                  label: "Mixed Latin/Cyrillic",
                  tone: "warning",
                }),
                decoded: `Định danh "${homoMatch[0]}" trộn lẫn chữ cái Latin với Cyrillic/Greek nhằm giả mạo hàm hoặc biến quen thuộc.`,
                reason:
                  "[Rule OBF-002] Tấn công Homoglyph (CVE-2021-42694) tạo hàm độc hại trông giống hệt hàm hợp lệ để đánh lừa người review code.",
              })
            );
          }
        }
      }

      // ---------------------------------------------------------
      // OBF-003: Off-Screen Horizontal Whitespace Padding (>=100 spaces or >=25 tabs)
      // ---------------------------------------------------------
      if (!reportedObf003 && isCodeFile && line.length >= 105) {
        const wsMatch = /( {100,}|\t{25,})(\S.*)$/.exec(line);
        if (wsMatch) {
          const padLen = wsMatch[1].length;
          const tail = wsMatch[2].trim();
          const prefix = line.slice(0, wsMatch.index).trimEnd();
          const padCol = wsMatch.index + padLen + 1;

          // Guardrail: Ensure the off-screen tail is executable code (not pure ASCII art / table padding)
          if (OFF_SCREEN_EXEC_TAIL_RE.test(tail)) {
            reportedObf003 = true;
            const unitLabel = wsMatch[1][0] === "\t" ? "TAB" : "DẤU CÁCH";
            const snippet = buildCodeSnippet(content, lineNum, "critical", {
              label: `${padLen} ${unitLabel} ẨN • Cột ${padCol}`,
              tone: "critical",
            }).map((cl) =>
              cl.num === lineNum
                ? {
                    ...cl,
                    text: `${prefix ? `${prefix} ` : ""}[··· ${padLen} ${unitLabel} ẨN ···] ${tail.slice(0, 140)}`,
                  }
                : cl
            );

            findings.push(
              createRawFinding({
                ruleId: "OBF-003",
                severity: "critical",
                layer: 2,
                weight: 92,
                isHardFloor: true,
                title: `Giấu mã thực thi sau ${padLen} khoảng trắng ngang tràn khỏi khung nhìn`,
                file: file.path,
                line: lineNum,
                column: padCol,
                tag: "Off-Screen Payload",
                code: snippet,
                decoded: `Đoạn mã bị đẩy sang cột ${padCol}: ${tail.slice(0, 220)}`,
                reason:
                  "[Rule OBF-003] Kỹ thuật cực phổ biến trong các Fake CVE PoC và BeaverTail: chèn hàng trăm dấu cách sau một câu lệnh bình thường để đẩy đoạn exec()/eval() ra ngoài khung cuộn ngang của GitHub.",
              })
            );
          }
        }
      }
    }
  }

  return findings;
}
