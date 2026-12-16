import zlib from "node:zlib";

export interface DecodedPayloadResult {
  decodedText: string;
  layersApplied: string[];
  iocs: string[];
  hasCriticalIoc: boolean;
}

const MAX_DECODE_DEPTH = 4;
const MAX_INFLATE_BYTES = 256 * 1024; // 256 KB safety cap against zip bombs

/**
 * Check whether a decoded string is mostly printable ASCII/UTF-8 text without UTF-8 decode errors
 */
function isMostlyPrintable(str: string): boolean {
  if (!str || str.length < 4) return false;
  if (str.includes("\uFFFD")) return false;
  let printable = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (
      (code >= 32 && code <= 126) ||
      code === 9 ||
      code === 10 ||
      code === 13 ||
      (code >= 0x00c0 && code <= 0x024f) || // Latin extended (Vietnamese, European)
      (code >= 0x1e00 && code <= 0x1eff) // Vietnamese precomposed
    ) {
      printable++;
    }
  }
  return printable / str.length >= 0.9;
}

/**
 * Check if raw buffer looks like UTF-16LE ASCII text (e.g. PowerShell -EncodedCommand)
 */
function tryDecodeUtf16Le(buf: Buffer): string | null {
  if (buf.length < 8 || buf.length % 2 !== 0) return null;
  let zeroHighBytes = 0;
  const pairs = buf.length / 2;
  for (let i = 1; i < buf.length; i += 2) {
    if (buf[i] === 0) zeroHighBytes++;
  }
  if (zeroHighBytes / pairs >= 0.75) {
    const text = buf.toString("utf16le").replace(/\0/g, "");
    if (isMostlyPrintable(text)) return text;
  }
  return null;
}

/**
 * Safely inflate zlib / gzip / raw deflate buffer with 256 KB memory cap
 */
function tryInflateBuffer(buf: Buffer): { text: string; codec: string } | null {
  if (buf.length < 4) return null;
  const b0 = buf[0];
  const b1 = buf[1];

  try {
    // Gzip magic: 1F 8B
    if (b0 === 0x1f && b1 === 0x8b) {
      const out = zlib.gunzipSync(buf, { maxOutputLength: MAX_INFLATE_BYTES });
      const text = tryDecodeUtf16Le(out) ?? out.toString("utf8");
      if (isMostlyPrintable(text)) return { text, codec: "gzip" };
    }
    // Zlib magic: 78 01 / 78 5E / 78 9C / 78 DA
    if (b0 === 0x78 && (b1 === 0x01 || b1 === 0x5e || b1 === 0x9c || b1 === 0xda)) {
      const out = zlib.inflateSync(buf, { maxOutputLength: MAX_INFLATE_BYTES });
      const text = tryDecodeUtf16Le(out) ?? out.toString("utf8");
      if (isMostlyPrintable(text)) return { text, codec: "zlib" };
    }
  } catch {
    // Not valid compressed data or exceeded safety cap
  }
  return null;
}

/**
 * Decode GlassWorm invisible Unicode Variation Selectors:
 *  - U+FE00..U+FE0F -> byte 0..15
 *  - U+E0100..U+E01EF -> byte 16..255
 *  - U+E0000..U+E007F -> ASCII tag 0..127
 */
export function decodeGlassWormUnicode(input: string): string | null {
  const bytes: number[] = [];
  let i = 0;
  while (i < input.length) {
    const cp = input.codePointAt(i) ?? 0;
    const step = cp > 0xffff ? 2 : 1;
    if (cp >= 0xfe00 && cp <= 0xfe0f) {
      bytes.push(cp - 0xfe00);
    } else if (cp >= 0xe0100 && cp <= 0xe01ef) {
      bytes.push(cp - 0xe0100 + 16);
    } else if (cp >= 0xe0020 && cp <= 0xe007e) {
      bytes.push(cp - 0xe0000);
    }
    i += step;
  }
  if (bytes.length < 4) return null;
  const text = Buffer.from(bytes).toString("utf8");
  return isMostlyPrintable(text) ? text : null;
}

/**
 * Decode String.fromCharCode(104, 116, 116, 112, ...) or numeric byte arrays
 */
function tryDecodeCharCodes(input: string): string | null {
  const m =
    /fromCharCode\s*\(\s*([0-9xXa-fA-F,\s]{10,})\s*\)/.exec(input) ??
    /bytes\s*\(\s*\[\s*([0-9,\s]{10,})\s*\]\s*\)/.exec(input);
  if (!m) return null;
  const nums = m[1]
    .split(",")
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n >= 0 && n <= 255);
  if (nums.length < 4) return null;
  const text = Buffer.from(nums).toString("utf8");
  return isMostlyPrintable(text) ? text : null;
}

/**
 * Decode \xNN or \uNNNN escaped sequences
 */
function tryDecodeEscapes(input: string): string | null {
  if (/(\\x[0-9a-fA-F]{2}){4,}/.test(input)) {
    const decoded = input.replace(/\\x([0-9a-fA-F]{2})/g, (_, h: string) =>
      String.fromCharCode(Number.parseInt(h, 16))
    );
    if (decoded !== input && isMostlyPrintable(decoded)) return decoded;
  }
  if (/(\\u[0-9a-fA-F]{4}){4,}/.test(input)) {
    const decoded = input.replace(/\\u([0-9a-fA-F]{4})/g, (_, h: string) =>
      String.fromCharCode(Number.parseInt(h, 16))
    );
    if (decoded !== input && isMostlyPrintable(decoded)) return decoded;
  }
  return null;
}

/**
 * Decode hex literal passed to fromhex / Buffer.from(..., 'hex') or long standalone hex string
 */
function tryDecodeHex(input: string): { text: string; codec: string } | null {
  const m =
    /(?:fromhex|Buffer\.from)\s*\(\s*["']([0-9a-fA-F]{16,})["']/.exec(input) ??
    /["']([0-9a-fA-F]{32,})["']/.exec(input);
  if (!m) return null;
  const hex = m[1];
  if (hex.length % 2 !== 0) return null;
  const buf = Buffer.from(hex, "hex");
  const inflated = tryInflateBuffer(buf);
  if (inflated) return { text: inflated.text, codec: `hex+${inflated.codec}` };
  const utf16 = tryDecodeUtf16Le(buf);
  if (utf16) return { text: utf16, codec: "hex+utf16le" };
  const text = buf.toString("utf8");
  if (isMostlyPrintable(text)) return { text, codec: "hex" };
  return null;
}

/**
 * Decode Base64 / Base64URL candidates (UTF-8, UTF-16LE, or zlib/gzip wrapped)
 */
function tryDecodeBase64(input: string, isSubsequentDepth = false): { text: string; codec: string } | null {
  // If we already decoded into clear URL/code without nested decode calls, stop peeling URL tokens
  if (
    isSubsequentDepth &&
    /https?:\/\//i.test(input) &&
    !/\b(b64decode|atob|Buffer\.from|FromBase64String|-EncodedCommand)\b/i.test(input)
  ) {
    return null;
  }

  const candidates: string[] = [];
  const psMatch = /-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=_-]{16,})/i.exec(input);
  if (psMatch) candidates.push(psMatch[1]);

  const b64Re = /(?:["'`]|^)([A-Za-z0-9+/_-]{16,}={0,2})(?:["'`]|$)/g;
  let m: RegExpExecArray | null;
  while ((m = b64Re.exec(input)) !== null) {
    candidates.push(m[1]);
  }
  // Fallback: unquoted Base64 token after whitespace (only on depth 0, and never inside a URL path)
  if (!isSubsequentDepth) {
    const looseRe = /(?:^|[\s(=])([A-Za-z0-9+/]{24,}={0,2})(?=[\s);]|$)/g;
    while ((m = looseRe.exec(input)) !== null) {
      if (!candidates.includes(m[1])) candidates.push(m[1]);
    }
  }

  for (const raw of candidates) {
    // Skip pure hex strings or URLs/paths
    if (/^[0-9a-fA-F]+$/.test(raw)) continue;
    if (/^https?:\/\//i.test(raw)) continue;
    const normalized = raw.replace(/-/g, "+").replace(/_/g, "/");
    const padded =
      normalized.length % 4 === 0
        ? normalized
        : normalized + "=".repeat(4 - (normalized.length % 4));
    const buf = Buffer.from(padded, "base64");
    if (buf.length < 6) continue;

    const inflated = tryInflateBuffer(buf);
    if (inflated) return { text: inflated.text, codec: `base64+${inflated.codec}` };

    const utf16 = tryDecodeUtf16Le(buf);
    if (utf16) return { text: utf16, codec: "base64+utf16le" };

    const utf8 = buf.toString("utf8");
    if (isMostlyPrintable(utf8) && utf8 !== raw) {
      return { text: utf8, codec: "base64" };
    }
  }
  return null;
}

/**
 * Decode URL-encoded payload (%XX)
 */
function tryDecodeUrlEncoding(input: string): string | null {
  const matches = input.match(/%[0-9a-fA-F]{2}/g);
  if (!matches || matches.length < 4) return null;
  try {
    const decoded = decodeURIComponent(input);
    if (decoded !== input && isMostlyPrintable(decoded)) return decoded;
  } catch {
    // Malformed percent-encoding
  }
  return null;
}

/**
 * Decode ROT13 only when ROT13 is explicitly referenced in surrounding code
 */
function tryDecodeRot13(input: string): string | null {
  if (!/rot_?13/i.test(input)) return null;
  const quoted = /["']([A-Za-z0-9:/._\s-]{12,})["']/.exec(input);
  if (!quoted) return null;
  const rot = quoted[1].replace(/[a-zA-Z]/g, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
  return isMostlyPrintable(rot) ? rot : null;
}

/**
 * Extract security IOCs (URLs, Webhooks, Raw IPs, Secret paths, Shell/Exec sinks) from decoded text
 */
export function extractIocsFromText(text: string): { iocs: string[]; hasCriticalIoc: boolean } {
  const iocs = new Set<string>();
  let hasCriticalIoc = false;

  const patterns: Array<{ re: RegExp; critical: boolean; prefix?: string }> = [
    {
      re: /https?:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/[^\s'"`)]+/gi,
      critical: true,
      prefix: "Discord Webhook: ",
    },
    {
      re: /https?:\/\/api\.telegram\.org\/bot[^\s'"`)]+/gi,
      critical: true,
      prefix: "Telegram C2: ",
    },
    {
      re: /https?:\/\/\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?[^\s'"`)]*/gi,
      critical: true,
      prefix: "Raw IP URL: ",
    },
    {
      re: /https?:\/\/[^\s'"`<>)]{8,}/gi,
      critical: false,
      prefix: "URL: ",
    },
    {
      re: /(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|Login Data|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa)/gi,
      critical: true,
      prefix: "Target: ",
    },
    {
      re: /(?:\/dev\/tcp\/[^\s'"`]+|Invoke-Expression|\bIEX\b|New-Object\s+Net\.WebClient|curl\s+[^\n|]+\|\s*(?:ba)?sh|JSON\.stringify\s*\(\s*process\.env\s*\))/gi,
      critical: true,
      prefix: "Exec/Exfil: ",
    },
  ];

  for (const { re, critical, prefix } of patterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      const value = m[0].trim();
      // Skip duplicate generic URL if already captured as Discord/Telegram/Raw IP
      if (prefix === "URL: " && Array.from(iocs).some((existing) => existing.includes(value))) {
        continue;
      }
      iocs.add(`${prefix ?? ""}${value}`);
      if (critical) hasCriticalIoc = true;
    }
  }

  return { iocs: Array.from(iocs).slice(0, 8), hasCriticalIoc };
}

/**
 * Recursively peel up to 4 encoding/compression layers without ever executing code (NO eval).
 */
export function deterministicDecodePayload(rawInput: string): DecodedPayloadResult | null {
  if (!rawInput || rawInput.length < 6) return null;

  let current = rawInput;
  const layersApplied: string[] = [];

  for (let depth = 0; depth < MAX_DECODE_DEPTH; depth++) {
    let next: string | null = null;
    let codec = "";

    const gw = decodeGlassWormUnicode(current);
    if (gw && !layersApplied.includes("glassworm-unicode")) {
      next = gw;
      codec = "glassworm-unicode";
    }

    if (!next) {
      const cc = tryDecodeCharCodes(current);
      if (cc) {
        next = cc;
        codec = "fromCharCode";
      }
    }

    if (!next) {
      const esc = tryDecodeEscapes(current);
      if (esc) {
        next = esc;
        codec = "escape";
      }
    }

    if (!next) {
      const hex = tryDecodeHex(current);
      if (hex) {
        next = hex.text;
        codec = hex.codec;
      }
    }

    if (!next) {
      const b64 = tryDecodeBase64(current, depth > 0);
      if (b64) {
        next = b64.text;
        codec = b64.codec;
      }
    }

    if (!next) {
      const urlDec = tryDecodeUrlEncoding(current);
      if (urlDec) {
        next = urlDec;
        codec = "url-decode";
      }
    }

    if (!next) {
      const rot = tryDecodeRot13(current);
      if (rot) {
        next = rot;
        codec = "rot13";
      }
    }

    if (!next || next === current) break;
    layersApplied.push(codec);
    current = next;
  }

  if (layersApplied.length === 0) return null;

  const { iocs, hasCriticalIoc } = extractIocsFromText(current);
  return {
    decodedText: current.trim().slice(0, 600),
    layersApplied,
    iocs,
    hasCriticalIoc,
  };
}
