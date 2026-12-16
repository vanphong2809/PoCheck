import path from "node:path";
import {
  buildCodeSnippet,
  createRawFinding,
  getLineNumberAtIndex,
  type RawFinding,
  type VirtualRepo,
} from "@/engine/types";

const IGNORED_ENTROPY_FILENAMES = new Set([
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

const SCANNABLE_CODE_EXTS = new Set([
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".py",
  ".rs",
  ".go",
  ".sh",
  ".bash",
  ".ps1",
  ".php",
  ".rb",
  ".java",
  ".cs",
]);

/**
 * Compute Shannon Entropy in bits per character.
 */
export function computeShannonEntropy(str: string): number {
  if (!str || str.length === 0) return 0;
  const freq = new Map<number, number>();
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    freq.set(code, (freq.get(code) ?? 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Check if a string literal should be excluded from high-entropy alerts to prevent False Positives.
 */
function isBenignHighEntropyLiteral(token: string, surroundingLine: string): boolean {
  // 1. Valid inline Data URIs for images, fonts, audio
  if (/^data:(image|font|audio|video)\/[a-z0-9.+-]+;base64,/i.test(token)) {
    return true;
  }
  // 2. Subresource Integrity (SRI) hashes & git/sha hashes
  if (/^(sha256|sha384|sha512)-[A-Za-z0-9+/=]{32,}$/i.test(token)) {
    return true;
  }
  // 3. PEM public keys / certificates
  if (
    /-----BEGIN\s+(PUBLIC KEY|CERTIFICATE|RSA PUBLIC KEY)-----/i.test(token) ||
    /-----BEGIN\s+(PUBLIC KEY|CERTIFICATE|RSA PUBLIC KEY)-----/i.test(surroundingLine)
  ) {
    return true;
  }
  // 4. SVG <path d="M..."> geometry coordinates
  if (
    /\bd\s*=\s*["']/.test(surroundingLine) &&
    /^[MmLlHhVvCcSsQqTtAaZz0-9.,\s+-]+$/.test(token)
  ) {
    return true;
  }
  // 5. Normal HTTPS documentation/CDN URLs without suspicious payload blobs
  if (/^https?:\/\/[a-z0-9.-]+\/[a-z0-9/_.-]+$/i.test(token)) {
    return true;
  }
  // 6. Natural language prose (contains multiple spaces or non-ASCII UTF-8 letters like Vietnamese/CJK)
  if ((token.match(/\s/g)?.length ?? 0) >= 3) {
    return true;
  }
  if (/[^\x20-\x7E]/.test(token)) {
    return true;
  }

  return false;
}

const NODE_SYSTEM_OR_EXEC_API_RE =
  /\b(child_process|os\.homedir|fs\.readFileSync|eval\s*\(\s*atob|new\s+Function|\/\.ssh|Login Data|discord\.com\/api\/webhooks|api\.telegram\.org\/bot)\b/i;

/**
 * Layer 2 Context-Aware Shannon Entropy & SVG Steganography Scanner (OBF-005)
 */
export function scanEntropyAndSvg(
  repo: VirtualRepo,
  entropyThreshold = 5.8
): RawFinding[] {
  const findings: RawFinding[] = [];

  for (const file of repo.files) {
    if (file.isBinary || !file.content) continue;
    const lower = file.path.toLowerCase();
    const baseName = path.basename(lower);
    const ext = path.extname(lower);
    const content = file.content;

    if (IGNORED_ENTROPY_FILENAMES.has(baseName) || lower.endsWith(".map")) {
      continue;
    }

    // ---------------------------------------------------------
    // 1. SVG Steganography & Script Scanner (BeaverTail SVG Vector)
    // ---------------------------------------------------------
    if (ext === ".svg") {
      const svgScriptMatch =
        /<script\b[^>]*>[\s\S]*?<\/script>|\bon(load|error|click)\s*=\s*["'][^"']*(eval|Function|atob|fetch|XMLHttpRequest|ActiveXObject|window\.location)/i.exec(
          content
        );
      if (svgScriptMatch) {
        const lineNum = getLineNumberAtIndex(content, svgScriptMatch.index);
        findings.push(
          createRawFinding({
            ruleId: "OBF-005",
            severity: "high",
            layer: 2,
            weight: 78,
            title: "Tệp ảnh .svg nhúng mã JavaScript thực thi (Mẫu BeaverTail SVG Stego)",
            file: file.path,
            line: lineNum,
            tag: "SVG Script Stego",
            code: buildCodeSnippet(content, lineNum, "high", {
              label: "Embedded SVG Script",
              tone: "warning",
            }),
            decoded: `Phát hiện mã kịch bản nhúng trong tệp ảnh vector ${file.path}: ${svgScriptMatch[0].slice(0, 140)}`,
            reason:
              "[Rule OBF-005] Ảnh SVG icon hợp lệ chỉ chứa hình học (<path>, <circle>, <rect>), không bao giờ nhúng thẻ <script> hay lệnh eval/fetch.",
          })
        );
      }
      continue;
    }

    if (!SCANNABLE_CODE_EXTS.has(ext)) continue;

    // ---------------------------------------------------------
    // 2. Anti-Spoofing .min.js Verification (Never blindly skip!)
    // ---------------------------------------------------------
    const isMinifiedJs =
      lower.endsWith(".min.js") ||
      lower.endsWith(".bundle.js") ||
      (ext === ".js" && content.length > 5000 && content.split(/\r?\n/).length <= 5);

    if (isMinifiedJs) {
      const hasNodeOrExec = NODE_SYSTEM_OR_EXEC_API_RE.exec(content);
      const hasHexObfuscator = /_0x[a-f0-9]{4,}/i.test(content);

      if (hasNodeOrExec || (file.isForkModified && hasHexObfuscator)) {
        const matchIdx = hasNodeOrExec?.index ?? 0;
        const lineNum = getLineNumberAtIndex(content, matchIdx);
        const entropy = computeShannonEntropy(content.slice(0, 4096));
        const severity = file.isForkModified && hasNodeOrExec ? "critical" : "high";

        findings.push(
          createRawFinding({
            ruleId: "OBF-005",
            severity,
            layer: 2,
            weight: severity === "critical" ? 86 : 75,
            title: file.isForkModified
              ? `Tệp nén/làm rối mới chèn sau khi Fork gọi API hệ thống (${file.path})`
              : `Tệp minified JS bất thường gọi API hệ thống/thực thi động (${hasNodeOrExec?.[0] ?? "_0x obfuscator"})`,
            file: file.path,
            line: lineNum,
            tag: "Obfuscated Minified JS",
            code: buildCodeSnippet(content, lineNum, severity, {
              label: `Entropy ${entropy.toFixed(2)}`,
              tone: "warning",
            }),
            decoded: `Tệp ${file.path} có Entropy ${entropy.toFixed(2)} và chứa lời gọi hệ thống/làm rối: ${hasNodeOrExec?.[0] ?? "_0x array obfuscation"}.`,
            reason:
              "[Rule OBF-005] Thư viện giao diện trình duyệt nén (.min.js) hợp lệ không gọi API hệ thống Node.js (child_process, os.homedir, .ssh) hay chèn mới vào bản Fork.",
          })
        );
      }
      // Otherwise clean browser vendor bundle -> 0 false alarms!
      continue;
    }

    // ---------------------------------------------------------
    // 3. Context-Aware Token-Window Shannon Entropy (>= 80 chars, H >= threshold)
    // ---------------------------------------------------------
    const lines = content.split(/\r?\n/);
    const stringLiteralRe = /(["'`])([A-Za-z0-9+/=\\_%:-]{80,})\1/g;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.length < 82) continue;
      // Skip comment-only lines
      const trimmed = line.trim();
      if (trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*")) {
        continue;
      }

      stringLiteralRe.lastIndex = 0;
      let m: RegExpExecArray | null;
      let lineReported = false;
      while ((m = stringLiteralRe.exec(line)) !== null) {
        const token = m[2];
        if (isBenignHighEntropyLiteral(token, line)) continue;

        const entropy = computeShannonEntropy(token);
        if (entropy >= entropyThreshold) {
          // Check if the same file also has dynamic execution / decode context
          const hasDecodeOrExec =
            /\b(eval|exec|Function|atob|b64decode|fromhex|Buffer\.from|decompress|FromBase64String)\b/i.test(
              content
            );

          // Guardrail: Standalone long random-looking string without any decoder/exec in file -> only flag if very high entropy (>= threshold + 0.35) or in fork diff
          if (!hasDecodeOrExec && !file.isForkModified && entropy < entropyThreshold + 0.35) {
            continue;
          }

          lineReported = true;
          const lineNum = i + 1;
          const severity = hasDecodeOrExec || file.isForkModified ? "high" : "medium";
          const weight = hasDecodeOrExec ? 74 : file.isForkModified ? 70 : 45;

          findings.push(
            createRawFinding({
              ruleId: "OBF-005",
              severity,
              layer: 2,
              weight,
              title: `Chuỗi mã hóa có độ hỗn loạn cao (Shannon Entropy: ${entropy.toFixed(2)} bits/byte)`,
              file: file.path,
              line: lineNum,
              column: m.index + 1,
              tag: "High Entropy Payload",
              code: buildCodeSnippet(content, lineNum, severity, {
                label: `Entropy ${entropy.toFixed(2)} (${token.length} chars)`,
                tone: "warning",
              }),
              decoded: `Phát hiện chuỗi mã hóa dài ${token.length} ký tự (Entropy ${entropy.toFixed(2)} >= ngưỡng ${entropyThreshold.toFixed(1)}): "${token.slice(0, 64)}..."`,
              reason: hasDecodeOrExec
                ? "[Rule OBF-005] Chuỗi dữ liệu độ nhiễu cao xuất hiện cùng hàm giải mã/thực thi động trong cùng tệp — dấu hiệu rõ rệt của payload bị làm rối."
                : "[Rule OBF-005] Phát hiện chuỗi dữ liệu ngẫu nhiên/mã hóa bất thường (đã loại trừ ảnh Data URI, mã băm SRI và khóa công khai).",
            })
          );
          break;
        }
      }

      if (lineReported) break; // Max 1 entropy alert per file to avoid noisy flooding
    }
  }

  return findings;
}
