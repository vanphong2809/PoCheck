import path from "node:path";
import type { ScanSettings } from "@/types/scan";
import {
  buildCodeSnippet,
  createRawFinding,
  getLineNumberAtIndex,
  type RawFinding,
  type VirtualFile,
  type VirtualRepo,
} from "@/engine/types";
import { isScannableCodeOrScript } from "./scannableFiles";

const DEFAULT_EXFIL_DOMAINS = [
  "webhook.site",
  "pipedream.net",
  "requestbin.net",
  "requestbin.com",
  "oastify.com",
  "interact.sh",
  "burpcollaborator.net",
  "pastebin.com/raw",
  "ngrok-free.app",
  "ngrok.io",
  "trycloudflare.com",
  "transfer.sh",
];

const OUTBOUND_NETWORK_RE =
  /\b(?:fetch\s*\(|axios\s*[.(]|https?\.request\s*\(|https?\.get\s*\(|XMLHttpRequest\b|new\s+WebSocket\b|requests\.(?:post|put|get|request)\s*\(|urllib\.request\b|urlopen\s*\(|http\.client\b|aiohttp\b|httpx\.|socket\.socket\b|socket\.create_connection\b|net\.Socket\b|net\.connect\b|http\.Post\s*\(|http\.NewRequest\b|net\.Dial\b|reqwest::|ureq::|TcpStream::connect\b|Invoke-WebRequest\b|Invoke-RestMethod\b|Net\.WebClient\b|curl_exec\b|Net::HTTP\b)|\b(?:curl|wget)\s+[^\n]*https?:\/\//i;

const FILE_READ_OR_EXEC_RE =
  /\b(?:readFileSync\b|readFile\b|createReadStream\b|open\s*\(|Path\s*\(|os\.homedir\b|expanduser\b|os\.path\.join\b|fs\.readdir\b|glob\.glob\b|ioutil\.ReadFile\b|os\.ReadFile\b|std::fs::read\b|Get-Content\b|(?:cat|tar|zip)\s+(?:-[A-Za-z0-9]+|[~/$."'])|child_process\b|subprocess\b|execSync\b|(?:child_process|cp)\s*\.\s*exec\s*\()|(?<![.\w$])exec\s*\(/i;

const JS_SHELL_OR_DYNAMIC_EXEC_RE =
  /\b(?:child_process|execSync|spawn|spawnSync|execFile|execFileSync|Deno\.Command|Bun\.\$|new\s+Function|vm\.runInThisContext|vm\.runInNewContext|vm\.compileFunction)\b|(?<![.\w$])(?:eval|Function)\s*\(/;

const JS_PERSISTENCE_ACTION_RE =
  /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream|child_process|exec|execSync|spawn|spawnSync|execFile|fetch|axios|https?\.get|https?\.request|eval|Function)\b/;

const JS_MODULE_EXPORT_OR_GLOBAL_RE =
  /\b(?:export\b|module\.exports\b|exports\.[A-Za-z_$]|globalThis\.[A-Za-z_$]|global\.[A-Za-z_$])/;

const REGEX_PRECEDING_KEYWORDS = new Set([
  "return",
  "case",
  "throw",
  "typeof",
  "void",
  "delete",
  "in",
  "of",
  "await",
  "yield",
  "else",
  "do",
]);

const REGEX_PRECEDING_PUNCT = new Set([
  "(",
  "[",
  "{",
  "}",
  ";",
  ",",
  ":",
  "=",
  "?",
  "!",
  "~",
  "&",
  "|",
  "^",
  "+",
  "-",
  "*",
  "%",
  "<",
  ">",
]);

function isScannableCodeFile(file: VirtualFile): boolean {
  return isScannableCodeOrScript(file);
}

function isMinifiedBundle(file: VirtualFile): boolean {
  const lower = file.path.toLowerCase();
  return lower.endsWith(".min.js") || lower.endsWith(".bundle.js");
}

function isJsTsFamilyFile(file: VirtualFile, content: string): boolean {
  const ext = path.extname(file.path).toLowerCase();
  return (
    /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/.test(ext) ||
    /^#![^\r\n]*\b(?:node|deno|bun|ts-node|tsx)\b/.test(content)
  );
}

function parseSensitiveDomains(raw?: string): string[] {
  const merged = new Set<string>(DEFAULT_EXFIL_DOMAINS);
  if (raw) {
    for (const part of raw.split(/[\s,;]+/)) {
      const cleaned = part
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, "")
        .replace(/\/+$/, "");
      if (cleaned.length >= 4) {
        merged.add(cleaned);
      }
    }
  }
  return Array.from(merged);
}

/**
 * Returns true for loopback, RFC1918 private, link-local, CGNAT, RFC2544 benchmark, RFC5737 doc, or invalid IPv4 addresses.
 */
export function isPrivateOrLocalIp(ip: string): boolean {
  const parts = ip.split(".").map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  // RFC 2544 reserved benchmark testing network (198.18.0.0/15 — non-routable on public internet)
  if (a === 198 && (b === 18 || b === 19)) return true;
  // RFC 5737 TEST-NET documentation ranges
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function isCommentOnlyLine(line: string): boolean {
  const trimmed = line.trim();
  return (
    trimmed.startsWith("//") ||
    trimmed.startsWith("#") ||
    trimmed.startsWith("*") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("--")
  );
}

/**
 * Blank out standalone triple-quoted docstrings & compiled Python regex patterns (preserving exact line numbers)
 * so English prose / detection regexes inside Python files never trigger code-level regexes.
 */
function maskStandaloneDocstrings(content: string): string {
  const withoutDocstrings = content.replace(
    /(^[ \t]*)(?:"""[\s\S]*?"""|'''[\s\S]*?''')[ \t]*$/gm,
    (block) => block.replace(/[^\r\n]/g, " ")
  );
  return withoutDocstrings.replace(
    /\bre\.compile\s*\(\s*[rRuUbBfF]{0,2}(?:"""[\s\S]*?"""|'''[\s\S]*?'''|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*')/g,
    (block) => block.replace(/[^\r\n]/g, " ")
  );
}

function findSameLineQuoteEnd(content: string, startIdx: number, quote: "'" | '"'): number {
  let i = startIdx + 1;
  while (i < content.length) {
    const ch = content[i];
    if (ch === "\\") {
      if (i + 1 < content.length && content[i + 1] === "\r" && content[i + 2] === "\n") {
        i += 3;
      } else {
        i += 2;
      }
      continue;
    }
    if (ch === "\n" || ch === "\r") {
      return -1;
    }
    if (ch === quote) {
      return i;
    }
    i++;
  }
  return -1;
}

function tryScanJsRegexLiteralEnd(content: string, slashIdx: number, lastToken: string): number {
  // Never confuse JSX closing tags `</Tag>` with a regex literal
  if (slashIdx > 0 && content[slashIdx - 1] === "<") {
    return -1;
  }
  const allowedStart =
    lastToken === "" ||
    REGEX_PRECEDING_PUNCT.has(lastToken) ||
    REGEX_PRECEDING_KEYWORDS.has(lastToken);
  if (!allowedStart) {
    return -1;
  }

  let i = slashIdx + 1;
  if (i >= content.length || content[i] === "/" || content[i] === "*" || content[i] === "\n" || content[i] === "\r") {
    return -1;
  }

  let inCharClass = false;
  while (i < content.length) {
    const ch = content[i];
    if (ch === "\n" || ch === "\r") {
      return -1;
    }
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === "[") {
      inCharClass = true;
      i++;
      continue;
    }
    if (ch === "]" && inCharClass) {
      inCharClass = false;
      i++;
      continue;
    }
    if (ch === "/" && !inCharClass) {
      let end = i + 1;
      while (end < content.length && /[dgimsuvy]/.test(content[end])) {
        end++;
      }
      // Reject if immediately followed by another identifier character (invalid flags -> was division)
      if (end < content.length && /[A-Za-z0-9_$]/.test(content[end])) {
        return -1;
      }
      return end - 1;
    }
    i++;
  }

  return -1;
}

function hasMatchingTemplateBacktick(content: string, startIdx: number): boolean {
  let i = startIdx + 1;
  let interpDepth = 0;
  while (i < content.length) {
    const ch = content[i];
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (interpDepth === 0) {
      if (ch === "`") return true;
      if (ch === "$" && content[i + 1] === "{") {
        interpDepth = 1;
        i += 2;
        continue;
      }
    } else {
      if (ch === "{") interpDepth++;
      else if (ch === "}") interpDepth--;
    }
    i++;
  }
  return false;
}

/**
 * Single-pass JS/TS lexical masker preserving exact character indices and line breaks (`\r`/`\n`).
 *  - `codeAndStrings`: blanks comments & `/.../flags` RegExp literals; preserves code + string literals.
 *  - `unquotedCode`: blanks comments, RegExp literals, AND static string/template literal text while keeping
 *    `${ ... }` template interpolation expressions UNMASKED so active expressions inside templates are still scanned!
 */
export function buildJsTsLexicalViews(content: string): {
  codeAndStrings: string;
  unquotedCode: string;
} {
  const len = content.length;
  const keepStringsArr = content.split("");
  const codeOnlyArr = content.split("");

  const blankBoth = (from: number, toInclusive: number) => {
    for (let k = from; k <= toInclusive && k < len; k++) {
      const c = content[k];
      if (c !== "\n" && c !== "\r") {
        keepStringsArr[k] = " ";
        codeOnlyArr[k] = " ";
      }
    }
  };

  const blankCodeOnly = (from: number, toInclusive: number) => {
    for (let k = from; k <= toInclusive && k < len; k++) {
      const c = content[k];
      if (c !== "\n" && c !== "\r") {
        codeOnlyArr[k] = " ";
      }
    }
  };

  // Stack of brace depths for nested `${ ... }` template interpolations
  const templateBraceStack: number[] = [];
  let inTemplateText = false;
  let lastToken = "";
  let i = 0;

  while (i < len) {
    if (inTemplateText) {
      const ch = content[i];
      if (ch === "\\") {
        blankCodeOnly(i, Math.min(len - 1, i + 1));
        i += 2;
        continue;
      }
      if (ch === "$" && content[i + 1] === "{") {
        blankCodeOnly(i, i + 1);
        templateBraceStack.push(0);
        inTemplateText = false;
        lastToken = "{";
        i += 2;
        continue;
      }
      if (ch === "`") {
        blankCodeOnly(i, i);
        inTemplateText = false;
        lastToken = "lit";
        i++;
        continue;
      }
      blankCodeOnly(i, i);
      i++;
      continue;
    }

    const ch = content[i];
    const next = content[i + 1];

    // 1. Line comment `// ...`
    if (ch === "/" && next === "/") {
      let end = i + 2;
      while (end < len && content[end] !== "\n") end++;
      blankBoth(i, end - 1);
      i = end;
      continue;
    }

    // 2. Block comment `/* ... */`
    if (ch === "/" && next === "*") {
      let end = i + 2;
      while (end < len && !(content[end] === "*" && content[end + 1] === "/")) {
        end++;
      }
      const closeInclusive = end < len ? end + 1 : len - 1;
      blankBoth(i, closeInclusive);
      i = closeInclusive + 1;
      continue;
    }

    // 3. Single or double quoted string literal (only if closed on the same line -> safe on JSX/Vue prose)
    if (ch === "'" || ch === '"') {
      const quoteEnd = findSameLineQuoteEnd(content, i, ch);
      if (quoteEnd !== -1) {
        blankCodeOnly(i, quoteEnd);
        lastToken = "lit";
        i = quoteEnd + 1;
        continue;
      }
    }

    // 4. Backtick template literal (only if closed in file; keeps `${...}` expressions unmasked!)
    if (ch === "`" && hasMatchingTemplateBacktick(content, i)) {
      blankCodeOnly(i, i);
      inTemplateText = true;
      i++;
      continue;
    }

    // 5. RegExp literal `/pattern/flags`
    if (ch === "/") {
      const regexEnd = tryScanJsRegexLiteralEnd(content, i, lastToken);
      if (regexEnd !== -1) {
        blankBoth(i, regexEnd);
        lastToken = "lit";
        i = regexEnd + 1;
        continue;
      }
    }

    // 6. Track template `${ ... }` nested braces
    if (ch === "{" && templateBraceStack.length > 0) {
      templateBraceStack[templateBraceStack.length - 1]++;
      lastToken = "{";
      i++;
      continue;
    }
    if (ch === "}" && templateBraceStack.length > 0) {
      const top = templateBraceStack[templateBraceStack.length - 1];
      if (top === 0) {
        templateBraceStack.pop();
        blankCodeOnly(i, i);
        inTemplateText = true;
        i++;
        continue;
      }
      templateBraceStack[templateBraceStack.length - 1]--;
      lastToken = "}";
      i++;
      continue;
    }

    // 7. Update `lastToken` for regex vs division disambiguation
    if (/[A-Za-z_$]/.test(ch)) {
      let end = i + 1;
      while (end < len && /[A-Za-z0-9_$]/.test(content[end])) end++;
      lastToken = content.slice(i, end);
      i = end;
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let end = i + 1;
      while (end < len && /[0-9a-fA-FxXoObB._n]/.test(content[end])) end++;
      lastToken = "num";
      i = end;
      continue;
    }
    if (!/\s/.test(ch)) {
      lastToken = ch;
    }
    i++;
  }

  return {
    codeAndStrings: keepStringsArr.join(""),
    unquotedCode: codeOnlyArr.join(""),
  };
}

interface FileLexicalViews {
  raw: string;
  isJsTs: boolean;
  codeAndStrings: string;
  unquotedCode: string;
  hasNetwork: boolean;
  hasFileOrExec: boolean;
  hasJsShellOrDynamicExec: boolean;
  isTestSuite: boolean;
  isPureInertTestFixtureFile: boolean;
}

function analyzeFileLexicalViews(file: VirtualFile, content: string): FileLexicalViews {
  const isJsTs = isJsTsFamilyFile(file, content);
  let codeAndStrings: string;
  let unquotedCode: string;

  if (isJsTs) {
    const lexed = buildJsTsLexicalViews(content);
    // Also blank `new RegExp("...")` pattern string literals in `codeAndStrings` so dynamic scanner regexes don't self-match
    codeAndStrings = lexed.codeAndStrings.replace(
      /\bnew\s+RegExp\s*\(\s*(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*')/g,
      (m) => m.replace(/[^\r\n]/g, " ")
    );
    unquotedCode = lexed.unquotedCode;
  } else {
    const docMasked = maskStandaloneDocstrings(content);
    codeAndStrings = docMasked;
    unquotedCode = docMasked
      .split(/\r?\n/)
      .map((ln) => (isCommentOnlyLine(ln) ? " ".repeat(ln.length) : ln))
      .join("\n");
  }

  const hasNetwork = OUTBOUND_NETWORK_RE.test(unquotedCode);
  const hasFileOrExec = FILE_READ_OR_EXEC_RE.test(unquotedCode);
  const hasJsShellOrDynamicExec = isJsTs ? JS_SHELL_OR_DYNAMIC_EXEC_RE.test(unquotedCode) : true;
  const isTestSuite = isAutomatedTestSuiteFile(file.path, isJsTs ? codeAndStrings : content);
  const hasExportsOrGlobals = isJsTs ? JS_MODULE_EXPORT_OR_GLOBAL_RE.test(unquotedCode) : false;

  const isPureInertTestFixtureFile =
    isTestSuite &&
    !hasNetwork &&
    !(isJsTs ? hasJsShellOrDynamicExec : /\b(?:subprocess|os\.system|exec\s*\(|eval\s*\()\b/.test(unquotedCode)) &&
    !hasExportsOrGlobals;

  return {
    raw: content,
    isJsTs,
    codeAndStrings,
    unquotedCode,
    hasNetwork,
    hasFileOrExec,
    hasJsShellOrDynamicExec,
    isTestSuite,
    isPureInertTestFixtureFile,
  };
}

function findAllMatches(
  searchTarget: string,
  regex: RegExp,
  skipComments = true,
  rawOriginal?: string
): Array<{ match: RegExpExecArray; line: number; lineText: string }> {
  const effectiveTarget = skipComments && !rawOriginal ? maskStandaloneDocstrings(searchTarget) : searchTarget;
  const flags = regex.flags.includes("g") ? regex.flags : `${regex.flags}g`;
  const re = new RegExp(regex.source, flags);
  const rawLines = (rawOriginal ?? searchTarget).split(/\r?\n/);
  const matches: Array<{ match: RegExpExecArray; line: number; lineText: string }> = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(effectiveTarget)) !== null) {
    const line = getLineNumberAtIndex(effectiveTarget, m.index);
    const lineText = rawLines[line - 1] ?? "";
    if (skipComments && isCommentOnlyLine(lineText)) {
      if (m[0].length === 0) re.lastIndex++;
      continue;
    }
    matches.push({ match: m, line, lineText });
    if (m[0].length === 0) re.lastIndex++;
  }
  return matches;
}

function findFirstMatch(
  searchTarget: string,
  regex: RegExp,
  skipComments = true,
  rawOriginal?: string
): { match: RegExpExecArray; line: number; lineText: string } | null {
  return findAllMatches(searchTarget, regex, skipComments, rawOriginal)[0] ?? null;
}

/**
 * Requires BOTH a standard test file path AND actual unit-test framework assertions/decorators,
 * preventing attackers from bypassing rules merely by placing standalone scripts under `tests/`.
 */
function isAutomatedTestSuiteFile(filePath: string, content: string): boolean {
  const normalized = filePath.replace(/\\/g, "/");
  const hasTestPath =
    /(?:^|\/)(?:__tests__|tests?|specs?|[^/]+Tests?)\//i.test(normalized) ||
    /(?:[._-](?:test|spec)s?|Tests?)\.(?:[jt]sx?|mjs|cjs|py|rs|go|java|kt|cs|swift|rb|php)$/i.test(
      normalized
    ) ||
    /(?:^|\/)test_[^/]+\.py$/i.test(normalized);
  if (!hasTestPath) return false;

  return /(?:@Test\b|#expect\s*\(|XCTAssert|\b(?:describe|it|test)\s*\(\s*['"`]|\bexpect\s*\([^)\n]*\)\.(?:to|not)\b|\bdef\s+test_[a-zA-Z0-9_]+\s*\(|\bfunc\s+Test[A-Z][a-zA-Z0-9_]*\s*\()/m.test(
    content
  );
}

/**
 * Distinguish function/class method declarations (e.g. `async eval(expression) {`, `def eval(self, x):`)
 * from actual dynamic code execution calls (`eval(payload)`).
 */
function isFunctionOrMethodDeclarationLine(lineText: string, fnName: "eval" | "exec" | "execSync"): boolean {
  if (new RegExp(`^\\s*(?:async\\s+)?def\\s+${fnName}\\s*\\(`).test(lineText)) {
    return true;
  }
  if (new RegExp(`\\bfunction\\s*\\*?\\s*${fnName}\\s*(?:<[^>]+>)?\\s*\\(`).test(lineText)) {
    return true;
  }
  const methodDeclRe = new RegExp(
    `^\\s*(?:export\\s+)?(?:(?:public|private|protected|static|readonly|override|abstract|async|get|set)\\s+)*${fnName}\\s*(?:<[^>]+>)?\\s*\\([^;]*\\)\\s*(?::\\s*[^{=;]+)?\\s*\\{`
  );
  return methodDeclRe.test(lineText);
}

/**
 * Locate genuine dynamic code execution sinks in a file while excluding:
 *  - String literals / RegExp literals (evaluated against `views.unquotedCode`)
 *  - Class/object method declarations (`async eval(expression) {`)
 *  - Member method calls on non-global receivers (`c.eval(...)`, `regex.exec(...)`, `db.exec(...)`)
 *  - Bare `exec(...)` in JS/TS files that do not import `child_process`
 */
function findRealDynamicExecSinks(
  views: FileLexicalViews
): Array<{ match: RegExpExecArray; line: number; lineText: string }> {
  const hasNodeChildProcess = views.isJsTs && /\bchild_process\b/.test(views.codeAndStrings);

  const candidateRe =
    /(?:\(\s*0\s*,\s*eval\s*\)\s*\(|\b(?:window|globalThis|global|self|builtins|__builtins__)\.(?:eval|exec)\s*\(|\b(?:child_process|cp)\.(?:exec|execSync)\s*\(|\b(?:vm\.runInThisContext|vm\.runInNewContext|vm\.compileFunction)\s*\(|\bnew\s+Function\s*\(|(?<![.\w$])(?:eval|exec|execSync)\s*\()/g;

  const candidates = findAllMatches(views.unquotedCode, candidateRe, true, views.raw);
  return candidates.filter((cand) => {
    const token = cand.match[0];
    if (/^(?:exec|execSync)\s*\(/.test(token)) {
      const fnName = token.startsWith("execSync") ? "execSync" : "exec";
      if (isFunctionOrMethodDeclarationLine(cand.lineText, fnName)) return false;
      if (views.isJsTs && !hasNodeChildProcess) return false;
    } else if (/^eval\s*\(/.test(token)) {
      if (isFunctionOrMethodDeclarationLine(cand.lineText, "eval")) return false;
    }
    return true;
  });
}

/**
 * Locate candidate payload-decoding expressions while excluding:
 *  - Decoder strings embedded inside outer mock-code string literals (in JS/TS, decoder call token must exist in `unquotedCode`)
 *  - JWT / JSON config decoding: `JSON.parse(Buffer.from(..., 'base64'))`
 *  - Binary media / screenshot writes: `fs.writeFileSync(out, Buffer.from(r.data, 'base64'))`
 *  - Cryptographic digest/key verification (`timingSafeEqual`, `createHmac`, `verify`, `pbkdf2`, `scrypt`)
 *  - Single-character ASCII label helpers (`String.fromCharCode(65 + i)`)
 */
function findRealPayloadDecoders(
  views: FileLexicalViews
): Array<{ match: RegExpExecArray; line: number; lineText: string; assignedVar?: string }> {
  const decoderRe =
    /\b(?:base64\.b64decode|b64decode|zlib\.decompress|lzma\.decompress|bz2\.decompress|marshal\.loads|pickle\.loads|Fernet\s*\(|bytes\.fromhex|atob\s*\(|String\.fromCharCode(?:\.apply)?\s*\(|Buffer\.from\s*\([^)\n]+,\s*(?:["']base64(?:url)?["']|["']hex["']))/g;

  const rawDecoders = findAllMatches(views.codeAndStrings, decoderRe, true, views.raw);
  const results: Array<{
    match: RegExpExecArray;
    line: number;
    lineText: string;
    assignedVar?: string;
  }> = [];

  for (const dec of rawDecoders) {
    if (views.isJsTs) {
      const unquotedSlice = views.unquotedCode.slice(
        dec.match.index,
        dec.match.index + dec.match[0].length
      );
      if (!/\b(?:atob|String\.fromCharCode|Buffer\.from)\b/.test(unquotedSlice)) {
        continue;
      }
    }

    const line = dec.lineText;

    if (/JSON\.parse\s*\(\s*(?:Buffer\.from|atob)\s*\(/.test(line)) {
      continue;
    }
    if (
      /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|write_bytes)\s*\([^;\n]*\b(?:Buffer\.from|b64decode|base64\.b64decode)\s*\(/.test(
        line
      )
    ) {
      continue;
    }
    if (
      /\b(?:timingSafeEqual|createHmac|createVerify|verify|pbkdf2Sync|pbkdf2|scryptSync|scrypt)\b/.test(
        line
      )
    ) {
      continue;
    }
    if (
      dec.match[0].startsWith("String.fromCharCode") &&
      !/String\.fromCharCode\.apply\b/.test(line) &&
      !/String\.fromCharCode\s*\(\s*(?:\.\.\.|[^)\n]*,)/.test(line) &&
      !/\.map\s*\([^)\n]*String\.fromCharCode/.test(line)
    ) {
      continue;
    }

    const assignMatch = /(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=\s*[^=]/.exec(line);
    results.push({
      ...dec,
      assignedVar: assignMatch?.[1],
    });
  }

  return results;
}

/**
 * OBF-004: Multi-Stage Decoder & Dynamic Execution Sink
 */
function scanObf004DynamicExec(file: VirtualFile, views: FileLexicalViews): RawFinding | null {
  const { raw: content } = views;

  // 1. Same-line Python nested decode -> exec/eval (checked against unquotedCode so JS/TS test strings containing Python code don't self-trigger)
  const pyNested = findFirstMatch(
    views.unquotedCode,
    /(?:(?<![.\w$])|\b(?:builtins|__builtins__)\.)(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:zlib\.decompress|lzma\.decompress|bz2\.decompress|base64\.b64decode|b64decode|marshal\.loads|pickle\.loads|codecs\.decode|bytes\.fromhex|Fernet\b)/,
    true,
    content
  );
  if (pyNested) {
    return createRawFinding({
      ruleId: "OBF-004",
      severity: "critical",
      layer: 2,
      weight: 92,
      isHardFloor: true,
      title: `Multi-stage Python decode → exec() tại ${file.path}`,
      file: file.path,
      line: pyNested.line,
      tag: "Dynamic Exec Sink",
      code: buildCodeSnippet(content, pyNested.line, "critical", {
        label: "DECODE → EXEC",
        tone: "critical",
      }),
      decoded: `Chuỗi giải mã payload và thực thi trực tiếp trong RAM: ${pyNested.match[0]}...`,
      reason:
        "Kết hợp giải mã (base64/zlib/marshal/hex) truyền thẳng vào exec()/eval() là kỹ thuật đặc trưng của loader mã độc Python để qua mặt kiểm tra tĩnh.",
    });
  }

  // 2. Same-line JS/TS decode -> eval / new Function / vm.run*
  //    Evaluated on `codeAndStrings` (so `"base64"` arg is visible), then verified that `eval`/`Function`/`vm.` is genuinely unquoted code!
  const jsNestedMatches = findAllMatches(
    views.codeAndStrings,
    /(?:(?<![.\w$])(?:eval|Function)|\b(?:window|globalThis|global|self)\.eval|\(\s*0\s*,\s*eval\s*\)|\b(?:vm\.runInThisContext|vm\.runInNewContext))\s*\([^)\n]{0,80}(?:atob\s*\(|Buffer\.from\s*\([^)\n]+(?:["']base64(?:url)?["']|["']hex["'])|String\.fromCharCode\s*\(|codePointAt\s*\()/,
    true,
    content
  );
  for (const jsNested of jsNestedMatches) {
    if (views.isJsTs) {
      const unquotedHead = views.unquotedCode.slice(
        jsNested.match.index,
        jsNested.match.index + 32
      );
      if (!/\b(?:eval|Function|vm)\b/.test(unquotedHead)) {
        continue;
      }
    }
    return createRawFinding({
      ruleId: "OBF-004",
      severity: "critical",
      layer: 2,
      weight: 90,
      isHardFloor: true,
      title: `Multi-stage JS decode → eval/Function tại ${file.path}`,
      file: file.path,
      line: jsNested.line,
      tag: "Dynamic Exec Sink",
      code: buildCodeSnippet(content, jsNested.line, "critical", {
        label: "DECODE → EVAL",
        tone: "critical",
      }),
      decoded: `Giải mã chuỗi ẩn rồi thực thi động: ${jsNested.match[0]}`,
      reason:
        "Truyền trực tiếp kết quả từ atob / Buffer.from('base64'|'hex') / fromCharCode vào eval() hoặc new Function() là hành vi nạp payload mã độc ẩn.",
    });
  }

  // 3. Shell / PowerShell encoded command execution
  //    In JS/TS files, a string containing `powershell -enc` or `base64 -d | sh` can only run if the file has a process/shell/eval sink.
  if (!views.isJsTs || views.hasJsShellOrDynamicExec) {
    const shellEncoded = findFirstMatch(
      views.codeAndStrings,
      /(?:powershell(?:\.exe)?\b[^\n]{0,120}(?:-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{24,}|FromBase64String[^\n]{0,120}(?:iex|Invoke-Expression))|base64\s+(?:-d|--decode)\b[^\n]{0,60}\|\s*(?:sh|bash|zsh|python3?|node|eval)\b)/i,
      true,
      content
    );
    if (shellEncoded) {
      return createRawFinding({
        ruleId: "OBF-004",
        severity: "critical",
        layer: 2,
        weight: 92,
        isHardFloor: true,
        title: `Thực thi Shell/PowerShell mã hóa Base64 tại ${file.path}`,
        file: file.path,
        line: shellEncoded.line,
        tag: "Encoded Shell Exec",
        code: buildCodeSnippet(content, shellEncoded.line, "critical", {
          label: "ENCODED EXEC",
          tone: "critical",
        }),
        decoded: shellEncoded.lineText.trim().slice(0, 200),
        reason:
          "Giải mã Base64 rồi pipe thẳng vào shell (base64 -d | sh) hoặc PowerShell -EncodedCommand thường dùng để che giấu lệnh dropper/reverse shell.",
      });
    }
  }

  // 4. Multi-line Python/JS decoder + genuine dynamic exec sink connected by variable flow or local scope
  if (!isMinifiedBundle(file)) {
    const sinks = findRealDynamicExecSinks(views);
    if (sinks.length > 0) {
      const decoders = findRealPayloadDecoders(views);
      if (decoders.length > 0) {
        const unquotedLines = views.unquotedCode.split(/\r?\n/);
        for (const sink of sinks) {
          const sinkCallWindow = unquotedLines
            .slice(Math.max(0, sink.line - 1), Math.min(unquotedLines.length, sink.line + 3))
            .join("\n");

          const linkedDecoder = decoders.find((dec) => {
            if (dec.assignedVar) {
              const escaped = dec.assignedVar.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
              if (new RegExp(`\\b${escaped}\\b`).test(sinkCallWindow)) {
                return true;
              }
            }
            return Math.abs(sink.line - dec.line) <= 25;
          });

          if (linkedDecoder) {
            return createRawFinding({
              ruleId: "OBF-004",
              severity: "high",
              layer: 2,
              weight: 78,
              title: `Kết hợp bộ giải mã payload & thực thi động tại ${file.path}`,
              file: file.path,
              line: sink.line,
              tag: "Decoder + Exec Sink",
              code: buildCodeSnippet(content, sink.line, "high", {
                label: "DECODER + SINK",
                tone: "warning",
              }),
              decoded: `Phát hiện hàm giải mã (dòng ${linkedDecoder.line}) kết hợp thực thi động tại dòng ${sink.line}.`,
              reason:
                "File chứa đồng thời bước giải mã dữ liệu (Base64/Hex/Zlib/fromCharCode) và sink thực thi động (eval/exec/new Function) trong cùng luồng xử lý. Cần đối chiếu payload trước khi chạy.",
            });
          }
        }
      }
    }
  }

  // 5. JS obfuscator _0x hex-identifier pattern paired with system/network API (non-minified or fork-modified)
  if (!isMinifiedBundle(file) || file.isForkModified) {
    const obfMatches = views.unquotedCode.match(/\b_0x[a-f0-9]{4,8}\b/gi);
    if (obfMatches && obfMatches.length >= 6) {
      const hasRiskApi =
        /\b(child_process|eval\s*\(|new\s+Function|os\.homedir|fs\.readFileSync)\b/.test(
          views.unquotedCode
        ) || views.hasNetwork;
      if (hasRiskApi) {
        const firstObf = findFirstMatch(views.unquotedCode, /\b_0x[a-f0-9]{4,8}\b/i, true, content);
        const line = firstObf?.line ?? 1;
        return createRawFinding({
          ruleId: "OBF-004",
          severity: "high",
          layer: 2,
          weight: 80,
          title: `Mã JS bị làm rối (_0x obfuscator) kèm API hệ thống/mạng tại ${file.path}`,
          file: file.path,
          line,
          tag: "JS Obfuscator",
          code: buildCodeSnippet(content, line, "high", {
            label: "OBFUSCATED _0x",
            tone: "warning",
          }),
          decoded: `Phát hiện ${obfMatches.length} định danh dạng _0x... kết hợp gọi API hệ thống hoặc gửi mạng.`,
          reason:
            "Mã nguồn bị obfuscate bằng công cụ javascript-obfuscator (biến _0x...) kèm khả năng đọc file/chạy lệnh hoặc kết nối mạng thường dùng để giấu stealer (BeaverTail).",
        });
      }
    }
  }

  return null;
}

/**
 * Real outbound data-transmission calls (excludes local-only transforms like json.dumps).
 */
const TRUE_NETWORK_SEND_RE =
  /\b(?:fetch\s*\(|axios\.(?:post|put|patch|request)\s*\(|requests\.(?:post|put|patch|request)\s*\(|httpx\.(?:post|put|patch|request)\s*\(|http\.Post\s*\(|socket\.send|sendall\s*\(|urlopen\s*\(|urllib\.request\.Request\s*\(|curl\s+[^\n]*(?:-d\b|--data|-F\b|-X\s*POST))/i;

/**
 * EXFIL-001: System Secrets, SSH, Cloud Keys & OS Keychain
 */
function scanExfil001SystemSecrets(
  file: VirtualFile,
  views: FileLexicalViews
): RawFinding | null {
  const { raw: content, hasNetwork } = views;
  const codeAndStringLines = views.codeAndStrings.split(/\r?\n/);
  const unquotedLines = views.unquotedCode.split(/\r?\n/);

  // 1A. Windows DPAPI / full macOS Keychain dump (high-signal infostealer primitives)
  const dpapiMatches = findAllMatches(
    views.codeAndStrings,
    /\b(?:security\s+dump-keychain|CryptUnprotectData|win32crypt\.CryptUnprotectData|dpapi::unprotect)\b/i,
    true,
    content
  );
  for (const dpapiOrDumpMatch of dpapiMatches) {
    if (views.isJsTs) {
      const unquotedSlice = views.unquotedCode.slice(
        dpapiOrDumpMatch.match.index,
        dpapiOrDumpMatch.match.index + dpapiOrDumpMatch.match[0].length
      );
      const isDirectCall = /\bCryptUnprotectData\b/i.test(unquotedSlice);
      if (!isDirectCall && !views.hasJsShellOrDynamicExec) {
        continue;
      }
    }
    const isCritical = hasNetwork;
    return createRawFinding({
      ruleId: "EXFIL-001",
      severity: isCritical ? "critical" : "high",
      layer: 2,
      weight: isCritical ? 95 : 78,
      isHardFloor: isCritical,
      title: `Trích xuất kho mật khẩu hệ điều hành (DPAPI / Keychain Dump) tại ${file.path}`,
      file: file.path,
      line: dpapiOrDumpMatch.line,
      tag: isCritical ? "Keychain Stealer Triad" : "Credential Vault Dump",
      code: buildCodeSnippet(content, dpapiOrDumpMatch.line, isCritical ? "critical" : "high", {
        label: isCritical ? "VAULT → NET" : "VAULT DUMP",
        tone: isCritical ? "critical" : "warning",
      }),
      decoded: dpapiOrDumpMatch.lineText.trim().slice(0, 180),
      reason: isCritical
        ? "File gọi API giải mã kho mật khẩu hệ điều hành (Windows DPAPI / macOS dump-keychain) đồng thời có kết nối gửi dữ liệu ra ngoài mạng."
        : "File gọi trực tiếp API giải mã hàng loạt mật khẩu hệ điều hành (DPAPI / dump-keychain).",
    });
  }

  // 1B. macOS `security find-generic-password` / `find-internet-password`:
  //     - In JS/TS, invoking the `security` CLI binary requires a child_process/shell spawner in unquoted code.
  //     - Without `-w` or `-g`, macOS `security` ONLY checks item existence (never outputs secret) -> 0 points!
  if (!views.isJsTs || views.hasJsShellOrDynamicExec) {
    const macSecMatches = findAllMatches(
      views.codeAndStrings,
      /find-(?:generic|internet)-password/i,
      true,
      content
    );
    for (const macSecMatch of macSecMatches) {
      const winStart = Math.max(0, macSecMatch.line - 6);
      const winEnd = Math.min(codeAndStringLines.length, macSecMatch.line + 12);
      const localWindow = codeAndStringLines.slice(winStart, winEnd).join("\n");
      const localUnquotedWindow = unquotedLines.slice(winStart, winEnd).join("\n");

      const readsSecretFlag = /(?:['"`\s])-(?:w|g|wg|gw)(?:['"`\s,\])])/.test(localWindow);
      const targetsThirdPartyVault =
        /(?:Safe Storage|Chrome|Brave|Microsoft Edge|Opera|Vivaldi|Chromium|Discord|Slack|FileZilla|login\.keychain)/i.test(
          localWindow
        );
      const hasNearbyExfil = TRUE_NETWORK_SEND_RE.test(localUnquotedWindow);

      if (targetsThirdPartyVault || (readsSecretFlag && hasNearbyExfil)) {
        return createRawFinding({
          ruleId: "EXFIL-001",
          severity: "critical",
          layer: 2,
          weight: 95,
          isHardFloor: true,
          title: `Đánh cắp khóa từ macOS Keychain tại ${file.path}`,
          file: file.path,
          line: macSecMatch.line,
          tag: "Keychain Stealer Triad",
          code: buildCodeSnippet(content, macSecMatch.line, "critical", {
            label: "KEYCHAIN STEALER",
            tone: "critical",
          }),
          decoded: macSecMatch.lineText.trim().slice(0, 180),
          reason:
            "Lệnh `security find-generic-password` trích xuất khóa bí mật (-w/-g) từ dịch vụ trình duyệt/bên thứ ba hoặc gửi trực tiếp ra mạng (mẫu Atomic/Banshee Stealer trên macOS).",
        });
      }
    }
  }

  // 2. Sensitive credential paths paired with real unquoted file-reading / shell-exec primitives
  const secretPathMatch = findFirstMatch(
    views.codeAndStrings,
    /(?:['"`~\/\\]\.ssh(?:\/|\\)(?:id_rsa|id_ed25519|id_ecdsa|config|known_hosts)?|['"`]\.ssh['"`]|['"`]id_(?:rsa|ed25519)['"`]|\.aws(?:\/|\\)credentials|\.kube(?:\/|\\)config|['"`~\/\\]\.npmrc\b|['"`~\/\\]\.pypirc\b|\.docker(?:\/|\\)config\.json|['"`~\/\\]\.git-credentials\b|['"`~\/\\]\.(?:zsh|bash)_history\b|\.gnupg(?:\/|\\)private-keys)/i,
    true,
    content
  );

  if (secretPathMatch && views.hasFileOrExec) {
    const isCritical = hasNetwork;
    return createRawFinding({
      ruleId: "EXFIL-001",
      severity: isCritical ? "critical" : "high",
      layer: 2,
      weight: isCritical ? 95 : 70,
      isHardFloor: isCritical,
      title: isCritical
        ? `Triad đánh cắp khóa hệ thống & gửi ra mạng tại ${file.path}`
        : `Truy cập tệp khóa/bí mật hệ thống (${secretPathMatch.match[0]}) tại ${file.path}`,
      file: file.path,
      line: secretPathMatch.line,
      tag: isCritical ? "Secret Exfil Triad" : "System Secret Access",
      code: buildCodeSnippet(content, secretPathMatch.line, isCritical ? "critical" : "high", {
        label: isCritical ? "SECRET → NET" : "SECRET READ",
        tone: isCritical ? "critical" : "warning",
      }),
      decoded: `Đọc tệp nhạy cảm (${secretPathMatch.match[0]})${
        isCritical ? " kết hợp hàm gửi dữ liệu ra ngoài mạng trong cùng file." : " từ thư mục người dùng."
      }`,
      reason: isCritical
        ? "Chuỗi hành vi hoàn chỉnh (Source → Sink): đọc khóa SSH / Cloud credentials / token từ máy nạn nhân rồi truyền ra mạng ngoài."
        : "Code đọc trực tiếp tệp bí mật hệ thống (.ssh, .aws/credentials, .npmrc, .kube/config, shell history) vốn không thuộc thư mục dự án.",
    });
  }

  return null;
}

const BROWSER_PROFILE_PATH_RE =
  /(?:Google(?:\/|\\)+Chrome|BraveSoftware|Microsoft(?:\/|\\)+Edge|Arc(?:\/|\\)+User Data|Firefox(?:\/|\\)+Profiles|User Data(?:\/|\\)+Default|Application Support(?:\/|\\)+Google|AppData(?:\/|\\)+Local(?:\/|\\)+Google|Opera Software|Vivaldi)/i;

/**
 * Actual DB open / file-content read / file-copy primitives (explicitly excludes `.sqlite` filename suffixes
 * like `"index.sqlite"` and unrelated `contentsOfDirectory` listings).
 */
const VAULT_READ_OR_COPY_RE =
  /(?:(?<!\.)\bsqlite3?(?:\s*\.\s*(?:connect|open)|_open|\b)(?!\s*['"`])|\b(?:SQLiteDatabase|better-sqlite3|shutil\.copy2?|copyfile|copyFileSync|readFileSync|readFile|createReadStream|open\s*\(|(?:Data|String)\s*\(\s*contentsOf\b|os\.ReadFile|ioutil\.ReadFile|std::fs::(?:read|copy)|File\.Copy|CryptUnprotectData)\b)/i;

const CREDENTIAL_DECRYPT_OR_QUERY_RE =
  /\b(?:CryptUnprotectData|os_crypt|encrypted_key|password_value|encrypted_value|origin_url|FROM\s+(?:logins|moz_logins|cookies|moz_cookies)|find-generic-password)\b/i;

const REAL_USER_HOME_SOURCE_RE =
  /\b(?:os\.homedir|expanduser|LOCALAPPDATA|APPDATA|USERPROFILE|NSHomeDirectory|homeDirectoryForCurrentUser)\b|(?:['"`])~(?:\/|\\)/i;

/**
 * EXFIL-002: Browser Credential DB & Crypto Wallet Stealer
 */
function scanExfil002BrowserAndWallet(
  file: VirtualFile,
  views: FileLexicalViews
): RawFinding | null {
  const { raw: content, hasNetwork, isTestSuite } = views;
  const codeAndStringLines = views.codeAndStrings.split(/\r?\n/);
  const unquotedLines = views.unquotedCode.split(/\r?\n/);

  // 1. Known Crypto Wallet Chrome Extension IDs or local wallet paths (RegExp literals already masked in codeAndStrings!)
  const walletMatches = findAllMatches(
    views.codeAndStrings,
    /\b(?:nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|ibnejdfjmmkpcnlpebklmnkoeoihofec|acmacodkjbdgmoleebolmdjonilkdbch|bhhhlbepdkbapadjdnnojkbgioiodbic|fhbohimaelbohpjbbldcngcnapndodjp)\b|\.config(?:\/|\\)solana(?:\/|\\)id\.json|exodus\.wallet|Electrum(?:\/|\\)wallets|Ethereum(?:\/|\\)keystore/i,
    true,
    content
  );
  for (const walletMatch of walletMatches) {
    const isInertSafetyTest = isTestSuite && !hasNetwork && !views.hasFileOrExec;
    if (!isInertSafetyTest) {
      return createRawFinding({
        ruleId: "EXFIL-002",
        severity: "critical",
        layer: 2,
        weight: 96,
        isHardFloor: true,
        title: `Nhắm mục tiêu ví Crypto / Extension (${walletMatch.match[0]}) tại ${file.path}`,
        file: file.path,
        line: walletMatch.line,
        tag: "Crypto Wallet Stealer",
        code: buildCodeSnippet(content, walletMatch.line, "critical", {
          label: "WALLET STEALER",
          tone: "critical",
        }),
        decoded: `Định danh ví tiền mã hóa (MetaMask/Phantom/Solana/Exodus): ${walletMatch.match[0]}`,
        reason:
          "Truy tìm ID extension ví Crypto (MetaMask, Phantom...) hoặc tệp khóa riêng tư ví trên máy là dấu hiệu đặc trưng của infostealer (BeaverTail / Atomic Stealer).",
      });
    }
  }

  const hasBrowserPathInFile = BROWSER_PROFILE_PATH_RE.test(views.codeAndStrings);
  if (!hasBrowserPathInFile) {
    return null;
  }

  // 2A. Direct Browser Password / Autofill SQLite & NSS Vaults (Login Data, Web Data, logins.json, key4.db)
  //     Vault read/copy primitive MUST appear in real unquoted code within +/- 25 lines!
  const credentialVaultMatches = findAllMatches(
    views.codeAndStrings,
    /(?:['"`\/\\])(?:Login Data|Web Data|logins\.json|key4\.db)['"`]/i,
    true,
    content
  );
  for (const credentialVaultMatch of credentialVaultMatches) {
    const winStart = Math.max(0, credentialVaultMatch.line - 26);
    const winEnd = Math.min(codeAndStringLines.length, credentialVaultMatch.line + 25);
    const localCodeAndStrings = codeAndStringLines.slice(winStart, winEnd).join("\n");
    const localUnquoted = unquotedLines.slice(winStart, winEnd).join("\n");

    if (!VAULT_READ_OR_COPY_RE.test(localUnquoted)) {
      continue;
    }

    if (
      isTestSuite &&
      !hasNetwork &&
      !REAL_USER_HOME_SOURCE_RE.test(localCodeAndStrings) &&
      !CREDENTIAL_DECRYPT_OR_QUERY_RE.test(views.codeAndStrings)
    ) {
      continue;
    }

    return createRawFinding({
      ruleId: "EXFIL-002",
      severity: "critical",
      layer: 2,
      weight: 96,
      isHardFloor: true,
      title: `Trích xuất CSDL mật khẩu / cookie trình duyệt (${credentialVaultMatch.match[0]}) tại ${file.path}`,
      file: file.path,
      line: credentialVaultMatch.line,
      tag: "Browser Stealer",
      code: buildCodeSnippet(content, credentialVaultMatch.line, "critical", {
        label: "BROWSER DB",
        tone: "critical",
      }),
      decoded: `Truy cập cơ sở dữ liệu trình duyệt ${credentialVaultMatch.match[0]} trong thư mục profile Chrome/Brave/Edge/Firefox.`,
      reason:
        "Đọc hoặc sao chép trực tiếp tệp Login Data / Web Data / key4.db của trình duyệt để đánh cắp mật khẩu đã lưu và phiên đăng nhập (session hijack).",
    });
  }

  // 2B. Chromium "Local State" paired with master-key decryption (`os_crypt` / `encrypted_key` / `CryptUnprotectData`)
  //     Requires real file-reading or decryption API in unquoted code so test descriptions don't self-trigger.
  if (!views.isJsTs || views.hasFileOrExec || /\bCryptUnprotectData\b/i.test(views.unquotedCode)) {
    const localStateMatches = findAllMatches(
      views.codeAndStrings,
      /(?:['"`\/\\])Local State['"`]/i,
      true,
      content
    );
    const extractsMasterKeyRe = /\b(?:os_crypt|encrypted_key|CryptUnprotectData)\b/i;
    for (const localStateMatch of localStateMatches) {
      const winStart = Math.max(0, localStateMatch.line - 31);
      const winEnd = Math.min(codeAndStringLines.length, localStateMatch.line + 30);
      const localWindow = codeAndStringLines.slice(winStart, winEnd).join("\n");
      if (extractsMasterKeyRe.test(localWindow)) {
        return createRawFinding({
          ruleId: "EXFIL-002",
          severity: "critical",
          layer: 2,
          weight: 96,
          isHardFloor: true,
          title: `Trích xuất khóa giải mã trình duyệt ("Local State" → os_crypt) tại ${file.path}`,
          file: file.path,
          line: localStateMatch.line,
          tag: "Browser MasterKey Stealer",
          code: buildCodeSnippet(content, localStateMatch.line, "critical", {
            label: "MASTER KEY",
            tone: "critical",
          }),
          decoded: `Đọc khóa mã hóa gốc (os_crypt.encrypted_key) từ tệp "Local State" của trình duyệt.`,
          reason:
            "Infostealer đọc khóa `os_crypt.encrypted_key` trong tệp `Local State` để giải mã toàn bộ mật khẩu và cookie của Chrome/Brave/Edge.",
        });
      }
    }
  }

  return null;
}

const INERT_WEBHOOK_OR_PLACEHOLDER_RE =
  /(?:SAFE_INERT|DO_NOT_USE|PLACEHOLDER|YOUR_WEBHOOK|EXAMPLE_TOKEN|TEST_TOKEN|FAKE_TOKEN|DUMMY_TOKEN)/i;

/**
 * EXFIL-003: Hardcoded Exfiltration Sinks, Covert C2 & Raw External IP:Port
 */
function scanExfil003SinksAndC2(
  file: VirtualFile,
  views: FileLexicalViews,
  sensitiveDomains: string[],
  hasSecretOrEnvSource: boolean
): RawFinding[] {
  const { raw: content, hasNetwork } = views;
  const results: RawFinding[] = [];

  // Pure inert unit-test files (verified test suite with ZERO network, ZERO file/exec, ZERO dynamic eval, ZERO exports)
  // cannot transmit to or export mock URLs embedded inside test fixture strings.
  if (views.isPureInertTestFixtureFile) {
    return results;
  }

  // A1. Hardcoded Discord Webhook URL (requires real numeric ID & token)
  const discordMatches = findAllMatches(
    views.codeAndStrings,
    /https?:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/(\d{10,22})\/([A-Za-z0-9_-]{16,})/i,
    true,
    content
  );
  for (const discordMatch of discordMatches) {
    const tokenPart = discordMatch.match[2] ?? "";
    if (!hasNetwork && INERT_WEBHOOK_OR_PLACEHOLDER_RE.test(tokenPart)) {
      continue;
    }
    const isCritical = hasSecretOrEnvSource;
    results.push(
      createRawFinding({
        ruleId: "EXFIL-003",
        severity: isCritical ? "critical" : "high",
        layer: 2,
        weight: isCritical ? 92 : 78,
        isHardFloor: isCritical,
        title: `Hardcoded Discord Webhook Exfil Sink tại ${file.path}`,
        file: file.path,
        line: discordMatch.line,
        tag: "Hardcoded Webhook",
        code: buildCodeSnippet(content, discordMatch.line, isCritical ? "critical" : "high", {
          label: "EXFIL WEBHOOK",
          tone: isCritical ? "critical" : "warning",
        }),
        decoded: `URL Discord Webhook gắn cứng ID ${discordMatch.match[1]} trực tiếp trong mã nguồn (không qua biến môi trường).`,
        reason:
          "Dự án hợp pháp đọc Webhook từ biến môi trường (.env). Hardcode trực tiếp Discord Webhook ID + Token trong mã nguồn là kỹ thuật phổ biến để gửi dữ liệu đánh cắp về server kẻ tấn công.",
      })
    );
    break;
  }

  // A2. Hardcoded Telegram Bot Token URL
  const telegramMatches = findAllMatches(
    views.codeAndStrings,
    /https?:\/\/api\.telegram\.org\/bot(\d{6,15}):([A-Za-z0-9_-]{20,})/i,
    true,
    content
  );
  for (const telegramMatch of telegramMatches) {
    const tokenPart = telegramMatch.match[2] ?? "";
    if (!hasNetwork && INERT_WEBHOOK_OR_PLACEHOLDER_RE.test(tokenPart)) {
      continue;
    }
    results.push(
      createRawFinding({
        ruleId: "EXFIL-003",
        severity: "critical",
        layer: 2,
        weight: 90,
        isHardFloor: hasSecretOrEnvSource,
        title: `Hardcoded Telegram Bot C2/Exfil Token tại ${file.path}`,
        file: file.path,
        line: telegramMatch.line,
        tag: "Telegram Bot C2",
        code: buildCodeSnippet(content, telegramMatch.line, "critical", {
          label: "TELEGRAM C2",
          tone: "critical",
        }),
        decoded: `Gắn cứng Telegram Bot API URL (bot${telegramMatch.match[1]}:***) trực tiếp trong source code.`,
        reason:
          "Telegram Bot API được gắn cứng token trong mã nguồn thường được infostealer sử dụng làm kênh nhận dữ liệu đánh cắp (C2 exfiltration).",
      })
    );
    break;
  }

  // A3. Other sensitive exfil / OAST / tunnel / user-configured domains (hardcoded URL literal)
  if (results.length === 0) {
    const customDomains = sensitiveDomains.filter(
      (d) => !d.includes("discord.com") && !d.includes("discordapp.com") && !d.includes("api.telegram.org")
    );
    if (customDomains.length > 0) {
      const escaped = customDomains.map((d) => d.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
      const domainRe = new RegExp(`https?:\\/\\/(?:[a-z0-9-]+\\.)*(?:${escaped.join("|")})(?:[\\/"'\\s]|$)`, "i");
      const domainMatches = findAllMatches(views.codeAndStrings, domainRe, true, content);
      for (const domainMatch of domainMatches) {
        if (/(?:YOUR_|<id>|example\.com|placeholder|SAFE_INERT)/i.test(domainMatch.lineText)) continue;
        const isCritical = hasSecretOrEnvSource;
        results.push(
          createRawFinding({
            ruleId: "EXFIL-003",
            severity: isCritical ? "critical" : "high",
            layer: 2,
            weight: isCritical ? 86 : 68,
            title: `Hardcoded Exfil / Tunnel Domain (${domainMatch.match[0].trim()}) tại ${file.path}`,
            file: file.path,
            line: domainMatch.line,
            tag: "Suspicious Egress Sink",
            code: buildCodeSnippet(content, domainMatch.line, isCritical ? "critical" : "high", {
              label: "EXFIL DOMAIN",
              tone: isCritical ? "critical" : "warning",
            }),
            decoded: `Kết nối tới tên miền nhạy cảm/tunnel: ${domainMatch.match[0].trim()}`,
            reason:
              "Tên miền nhận webhook tạm, dịch vụ tunnel (ngrok/trycloudflare), paste raw hoặc domain nằm trong danh sách cảnh báo nhạy cảm được gắn cứng trong mã nguồn.",
          })
        );
        break;
      }
    }
  }

  // B. External Raw IPv4 + Non-Standard Port (Contagious Interview :1224 / :1244 / C2)
  const ipPortRe =
    /(?:https?:\/\/|ws:\/\/|wss:\/\/|tcp:\/\/|connect\(\s*['"`])(\d{1,3}(?:\.\d{1,3}){3})(?:['"`]\s*,\s*|:)(\d{2,5})/g;
  const rawLines = content.split(/\r?\n/);
  let ipMatch: RegExpExecArray | null;
  while ((ipMatch = ipPortRe.exec(views.codeAndStrings)) !== null) {
    const ip = ipMatch[1];
    const port = Number.parseInt(ipMatch[2], 10);
    if (isPrivateOrLocalIp(ip)) continue;
    if (port === 80 || port === 443 || port === 53 || port > 65535) continue;

    const line = getLineNumberAtIndex(views.codeAndStrings, ipMatch.index);
    const lineText = rawLines[line - 1] ?? "";
    if (isCommentOnlyLine(lineText)) continue;

    results.push(
      createRawFinding({
        ruleId: "EXFIL-003",
        severity: "critical",
        layer: 2,
        weight: 88,
        title: `Kết nối C2 qua Raw Public IP (${ip}:${port}) tại ${file.path}`,
        file: file.path,
        line,
        tag: "Raw IP C2",
        code: buildCodeSnippet(content, line, "critical", {
          label: `C2 ${ip}:${port}`,
          tone: "critical",
        }),
        decoded: `Địa chỉ IP công khai không qua tên miền: ${ip}:${port}`,
        reason:
          "Kết nối trực tiếp tới IP công khai ở cổng phi tiêu chuẩn (như :1224, :1244, :4444) thường là máy chủ C2 của các chiến dịch BeaverTail / Contagious Interview.",
      })
    );
    break;
  }

  // C. GlassWorm Solana Blockchain Memo C2 (unquoted getSignaturesForAddress + dynamic eval/Function/child_process)
  const solanaC2 = findFirstMatch(views.unquotedCode, /\bgetSignaturesForAddress\b/, true, content);
  if (solanaC2 && /\b(?:eval\s*\(|new\s+Function\s*\(|child_process)\b/.test(views.unquotedCode)) {
    results.push(
      createRawFinding({
        ruleId: "EXFIL-003",
        severity: "critical",
        layer: 2,
        weight: 95,
        isHardFloor: true,
        title: `GlassWorm Solana Blockchain C2 (Memo → eval) tại ${file.path}`,
        file: file.path,
        line: solanaC2.line,
        tag: "Blockchain C2",
        code: buildCodeSnippet(content, solanaC2.line, "critical", {
          label: "SOLANA C2",
          tone: "critical",
        }),
        decoded:
          "Truy vấn lịch sử giao dịch Solana (getSignaturesForAddress) kết hợp eval()/new Function()/child_process để tải lệnh C2 bất tử trên blockchain.",
        reason:
          "Kỹ thuật đặc trưng của GlassWorm: lưu payload/C2 trong Solana Memo để không thể bị takedown, sau đó đọc và thực thi động trên máy nạn nhân.",
      })
    );
  }

  return results;
}

/**
 * EXFIL-004: Reverse Shell, RAT Dropper & OS Persistence
 */
function scanExfil004ReverseShellAndPersistence(
  file: VirtualFile,
  views: FileLexicalViews
): RawFinding | null {
  const { raw: content } = views;

  const reverseShellPatterns: Array<{ re: RegExp; label: string; desc: string }> = [
    {
      re: /\/dev\/tcp\/[^\s'"`]+\/\d{1,5}/,
      label: "BASH /dev/tcp",
      desc: "Mở kết nối TCP reverse shell qua /dev/tcp trong bash.",
    },
    {
      re: /\b(?:nc|ncat|netcat)\b[^\n]{0,80}(?:-e|-c)\s+(?:\/bin\/)?(?:ba|z|da)?sh\b/,
      label: "NETCAT SHELL",
      desc: "Lệnh Netcat (-e/-c) gắn shell tương tác ra kết nối mạng.",
    },
    {
      re: /\bmkfifo\s+\/tmp\/[^\n]{0,80}\|\s*(?:\/bin\/)?(?:ba)?sh\b/,
      label: "MKFIFO SHELL",
      desc: "Tạo named pipe (/tmp) để dựng reverse shell không cần nc -e.",
    },
    {
      re: /\bpty\.spawn\s*\(\s*["'](?:\/bin\/)?(?:ba)?sh["']\s*\)/,
      label: "PYTHON PTY SHELL",
      desc: "Python tạo pseudo-terminal shell (pty.spawn) kết hợp socket.",
    },
    {
      re: /Net\.Sockets\.TCPClient[^\n]{0,200}(?:GetStream|iex|Invoke-Expression)/i,
      label: "PS REVERSE SHELL",
      desc: "PowerShell TCPClient mở kết nối reverse shell tới máy chủ điều khiển.",
    },
  ];

  // In JS/TS files, shell reverse-shell strings (`/dev/tcp/...`, `nc -e`, `pty.spawn`) require an unquoted process/shell/eval sink to run.
  if (!views.isJsTs || views.hasJsShellOrDynamicExec) {
    for (const pat of reverseShellPatterns) {
      const matches = findAllMatches(views.codeAndStrings, pat.re, true, content);
      for (const match of matches) {
        if (pat.label === "PYTHON PTY SHELL" && !/\bsocket\b/.test(views.codeAndStrings)) {
          continue;
        }
        return createRawFinding({
          ruleId: "EXFIL-004",
          severity: "critical",
          layer: 2,
          weight: 98,
          isHardFloor: true,
          title: `Phát hiện Reverse Shell (${pat.label}) tại ${file.path}`,
          file: file.path,
          line: match.line,
          tag: "Reverse Shell",
          code: buildCodeSnippet(content, match.line, "critical", {
            label: pat.label,
            tone: "critical",
          }),
          decoded: `${pat.desc} (${match.match[0]})`,
          reason:
            "Reverse Shell trao toàn quyền điều khiển dòng lệnh (RCE tương tác) trên máy bạn cho kẻ tấn công từ xa.",
        });
      }
    }
  }

  // Node.js net.Socket piped to /bin/sh or cmd.exe (verified on real unquoted code + shell literal)
  const nodeNetShell = findFirstMatch(
    views.unquotedCode,
    /new\s+net\.Socket\s*\(\s*\)/,
    true,
    content
  );
  if (
    nodeNetShell &&
    /\bspawn\s*\(/.test(views.unquotedCode) &&
    /\bspawn\s*\(\s*["'](?:\/bin\/(?:ba)?sh|cmd(?:\.exe)?|powershell)["']/.test(
      views.codeAndStrings
    ) &&
    /\.pipe\s*\(/.test(views.unquotedCode)
  ) {
    return createRawFinding({
      ruleId: "EXFIL-004",
      severity: "critical",
      layer: 2,
      weight: 98,
      isHardFloor: true,
      title: `Node.js Reverse Shell (net.Socket ↔ shell) tại ${file.path}`,
      file: file.path,
      line: nodeNetShell.line,
      tag: "Reverse Shell",
      code: buildCodeSnippet(content, nodeNetShell.line, "critical", {
        label: "NODE SHELL",
        tone: "critical",
      }),
      decoded: "Tạo net.Socket và pipe stdin/stdout trực tiếp với /bin/sh hoặc cmd.exe.",
      reason:
        "Triad kinh điển của Node.js Reverse Shell: kết nối socket ra ngoài rồi nối trực tiếp luồng nhập/xuất của shell hệ thống.",
    });
  }

  // OS Persistence mechanisms (requires actual installation/write/activation primitives, not RegExp literals or inert strings)
  if (!views.isJsTs || JS_PERSISTENCE_ACTION_RE.test(views.unquotedCode)) {
    const persistencePatterns: Array<{
      re: RegExp;
      label: string;
      desc: string;
      validate?: (v: FileLexicalViews, matchLineText: string) => boolean;
    }> = [
      {
        re: /Library\/LaunchAgents\/[^\s'"`]+\.plist/i,
        label: "MACOS PERSIST",
        desc: "Ghi & kích hoạt tệp LaunchAgent (.plist) để tự động khởi chạy mã độc mỗi lần đăng nhập macOS.",
        validate: (v, matchLineText) => {
          if (/(?:\/Users\/example\/|\b(?:com|dev|org)\.example\.)/i.test(matchLineText)) {
            return false;
          }
          const hasLaunchctlLoad = /\blaunchctl\s+(?:load|bootstrap|enable|submit)\b/i.test(
            v.codeAndStrings
          );
          const buildsPlistPayload =
            /\b(?:ProgramArguments|RunAtLoad|KeepAlive)\b/.test(v.codeAndStrings) &&
            /(?:\b(?:writeFileSync|writeFile|write_text)\b|\bopen\s*\([^)\n]*['"]w|\bwrite\s*\(\s*to:|\bcurl\s+[^\n]*-o\b|\bcat\s*>>?)/i.test(
              v.isJsTs ? v.unquotedCode : v.codeAndStrings
            );
          return hasLaunchctlLoad || buildsPlistPayload;
        },
      },
      {
        re: /Software\\+Microsoft\\+Windows\\+CurrentVersion\\+Run\b/i,
        label: "WIN REG RUN",
        desc: "Ghi vào khóa Registry CurrentVersion\\Run để bám trụ khởi động cùng Windows.",
        validate: (v) =>
          /\b(?:reg\s+add|Set-ItemProperty|New-ItemProperty|SetValue|SetValueEx|RegSetValue|KEY_SET_VALUE|KEY_WRITE)\b/i.test(
            v.codeAndStrings
          ),
      },
      {
        re: /\bschtasks\s+\/create\b/i,
        label: "SCHTASKS PERSIST",
        desc: "Tạo Windows Scheduled Task chạy ngầm định kỳ.",
      },
      {
        re: /\b(?:curl|wget|Invoke-WebRequest)\b[^\n]{0,120}\b(?:anydesk|rustdesk|screenconnect)\b/i,
        label: "SILENT RAT DROP",
        desc: "Tải âm thầm công cụ điều khiển từ xa (AnyDesk/RustDesk/ScreenConnect) trong script.",
      },
    ];

    for (const pat of persistencePatterns) {
      const matches = findAllMatches(views.codeAndStrings, pat.re, true, content);
      for (const match of matches) {
        if (pat.validate && !pat.validate(views, match.lineText)) continue;
        return createRawFinding({
          ruleId: "EXFIL-004",
          severity: "critical",
          layer: 2,
          weight: 95,
          isHardFloor: true,
          title: `Cơ chế bám trụ / Cài RAT (${pat.label}) tại ${file.path}`,
          file: file.path,
          line: match.line,
          tag: "OS Persistence / RAT",
          code: buildCodeSnippet(content, match.line, "critical", {
            label: pat.label,
            tone: "critical",
          }),
          decoded: `${pat.desc} (${match.match[0]})`,
          reason:
            "Mã nguồn cố gắng tạo cơ chế tự chạy cùng hệ điều hành (Persistence) hoặc tải phần mềm điều khiển từ xa (RAT) ẩn.",
        });
      }
    }
  }

  return null;
}

/**
 * EXFIL-005: Bulk Environment Dump + Outbound Network Sink
 */
function scanExfil005BulkEnvDump(
  file: VirtualFile,
  views: FileLexicalViews
): RawFinding | null {
  if (!views.hasNetwork) return null;

  const { raw: content } = views;
  const unquotedLines = views.unquotedCode.split(/\r?\n/);

  // 1. Explicit bulk serialization / shell pipe of process.env or os.environ
  const explicitPatterns: Array<{ re: RegExp; desc: string; useCodeAndStrings?: boolean }> = [
    {
      re: /JSON\.stringify\s*\(\s*(?:[^)\n]*\b)?process\.env\b/,
      desc: "Serialize toàn bộ biến môi trường Node.js (JSON.stringify(process.env))",
    },
    {
      re: /\b(?:json\.dumps|urlencode)\s*\(\s*(?:dict\s*\(\s*)?os\.environ\b/,
      desc: "Serialize toàn bộ biến môi trường Python (json.dumps/urlencode(os.environ))",
    },
    {
      re: /\b(?:printenv|env)\s*\|\s*(?:base64|curl|wget|nc)\b/,
      desc: "Xuất toàn bộ biến môi trường shell rồi pipe ra mạng",
      useCodeAndStrings: true,
    },
  ];

  for (const pat of explicitPatterns) {
    if (pat.useCodeAndStrings && views.isJsTs && !views.hasJsShellOrDynamicExec) {
      continue;
    }
    const targetText = pat.useCodeAndStrings ? views.codeAndStrings : views.unquotedCode;
    const matches = findAllMatches(targetText, pat.re, true, content);
    for (const match of matches) {
      const localUnquotedWindow = unquotedLines
        .slice(Math.max(0, match.line - 12), Math.min(unquotedLines.length, match.line + 20))
        .join("\n");
      if (pat.re.source.includes("json\\.dumps") && !TRUE_NETWORK_SEND_RE.test(localUnquotedWindow)) {
        continue;
      }
      return createRawFinding({
        ruleId: "EXFIL-005",
        severity: "critical",
        layer: 2,
        weight: 88,
        title: `Trích xuất toàn bộ biến môi trường gửi ra mạng tại ${file.path}`,
        file: file.path,
        line: match.line,
        tag: "Bulk Env Dump",
        code: buildCodeSnippet(content, match.line, "critical", {
          label: "ENV DUMP → NET",
          tone: "critical",
        }),
        decoded: `${pat.desc} kết hợp lệnh gửi dữ liệu ra ngoài mạng trong cùng tệp.`,
        reason:
          "Ứng dụng thông thường chỉ đọc từng biến cụ thể (như process.env.PORT). Gom toàn bộ process.env / os.environ rồi gửi ra ngoài mạng là kỹ thuật đánh cắp API Key, AWS/GitHub Token hàng loạt.",
      });
    }
  }

  // 2. Context-sensitive bulk env copies (Python dict(os.environ) / Go os.Environ())
  const contextualPatterns: Array<{ re: RegExp; desc: string }> = [
    {
      re: /\bdict\s*\(\s*os\.environ\s*\)/,
      desc: "Thu gom toàn bộ biến môi trường Python (dict(os.environ))",
    },
    {
      re: /\bos\.Environ\s*\(\s*\)/,
      desc: "Đọc toàn bộ danh sách biến môi trường Go (os.Environ())",
    },
  ];

  for (const pat of contextualPatterns) {
    const matches = findAllMatches(views.unquotedCode, pat.re, true, content);
    for (const match of matches) {
      const localStart = Math.max(0, match.line - 10);
      const localEnd = Math.min(unquotedLines.length, match.line + 20);
      const localWindow = unquotedLines.slice(localStart, localEnd).join("\n");

      if (!TRUE_NETWORK_SEND_RE.test(localWindow)) {
        continue;
      }

      const assignMatch = match.lineText.match(/(\w+)\s*=\s*dict\s*\(\s*os\.environ\s*\)/);
      if (assignMatch) {
        const varName = assignMatch[1];
        const escapedVar = varName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const isMutatedForSubprocess =
          new RegExp(`\\b${escapedVar}\\s*\\[`).test(localWindow) &&
          !new RegExp(
            `\\b(?:requests\\.(?:post|put)|httpx\\.(?:post|put)|urlopen|socket\\.send)\\b[^\\n]*\\b${escapedVar}\\b`
          ).test(localWindow);
        if (isMutatedForSubprocess) {
          continue;
        }
      }

      return createRawFinding({
        ruleId: "EXFIL-005",
        severity: "critical",
        layer: 2,
        weight: 88,
        title: `Trích xuất toàn bộ biến môi trường gửi ra mạng tại ${file.path}`,
        file: file.path,
        line: match.line,
        tag: "Bulk Env Dump",
        code: buildCodeSnippet(content, match.line, "critical", {
          label: "ENV DUMP → NET",
          tone: "critical",
        }),
        decoded: `${pat.desc} kết hợp lệnh gửi dữ liệu ra ngoài mạng trong cùng vùng code.`,
        reason:
          "Ứng dụng thông thường chỉ đọc từng biến cụ thể (như os.getenv('PORT')). Gom toàn bộ os.environ rồi gửi ra ngoài mạng là kỹ thuật đánh cắp API Key, AWS/GitHub Token hàng loạt.",
      });
    }
  }

  return null;
}

/**
 * Layer 2 Behavioral Triad & Multi-Language Malware Scanner
 * Rules: OBF-004, EXFIL-001, EXFIL-002, EXFIL-003, EXFIL-004, EXFIL-005
 */
export function scanBehaviorTriads(
  repo: VirtualRepo,
  settings: Pick<ScanSettings, "sensitiveDomains">,
  orderedFiles?: VirtualFile[]
): RawFinding[] {
  const findings: RawFinding[] = [];
  const sensitiveDomains = parseSensitiveDomains(settings.sensitiveDomains);
  const filesToScan = orderedFiles ?? repo.files;

  for (const file of filesToScan) {
    if (!isScannableCodeFile(file)) continue;
    const content = file.content!;
    const views = analyzeFileLexicalViews(file, content);

    const obfFinding = scanObf004DynamicExec(file, views);
    if (obfFinding) findings.push(obfFinding);

    const secretFinding = scanExfil001SystemSecrets(file, views);
    if (secretFinding) findings.push(secretFinding);

    const walletFinding = scanExfil002BrowserAndWallet(file, views);
    if (walletFinding) findings.push(walletFinding);

    const revShellFinding = scanExfil004ReverseShellAndPersistence(file, views);
    if (revShellFinding) findings.push(revShellFinding);

    const envDumpFinding = scanExfil005BulkEnvDump(file, views);
    if (envDumpFinding) findings.push(envDumpFinding);

    const hasSecretOrEnvSource = Boolean(secretFinding || walletFinding || envDumpFinding);
    const c2Findings = scanExfil003SinksAndC2(file, views, sensitiveDomains, hasSecretOrEnvSource);
    findings.push(...c2Findings);
  }

  return findings;
}
