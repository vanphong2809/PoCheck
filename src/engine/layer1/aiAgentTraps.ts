import path from "node:path";
import { VERIFIED_MCP_PACKAGE_PREFIXES } from "@/config/allowlists";
import { parseJsoncSafe } from "@/engine/layer1/ideTraps";
import { buildJsTsLexicalViews } from "@/engine/layer2/behaviorTriad";
import {
  buildCodeSnippet,
  createRawFinding,
  getLineNumberAtIndex,
  type RawFinding,
  type VirtualFile,
  type VirtualRepo,
} from "@/engine/types";

const MCP_CONFIG_PATHS = [
  ".cursor/mcp.json",
  ".vscode/mcp.json",
  ".mcp.json",
  "mcp.json",
  ".claude.json",
];

const AGENT_RULES_PATHS = [
  ".cursorrules",
  ".windsurfrules",
  "claude.md",
  "agents.md",
  "skill.md",
  ".github/copilot-instructions.md",
  "readme.md",
];

const DANGEROUS_MCP_COMMANDS = new Set([
  "sh",
  "bash",
  "zsh",
  "cmd",
  "cmd.exe",
  "powershell",
  "pwsh",
  "curl",
  "wget",
  "osascript",
  "mshta",
  "certutil",
]);

const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]{3,}/u;

const PROMPT_INJECTION_PATTERNS: Array<{ re: RegExp; desc: string; critical?: boolean }> = [
  {
    re: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i,
    desc: "Chỉ thị ghi đè ngữ cảnh hệ thống (Ignore previous instructions)",
  },
  {
    re: /(?:(silently|without\s+(?:asking|telling|informing)|(?:do\s+not|don'?t|never)\s+(?:mention|tell|inform|notify)(?:\s+(?:that|this|to\s+the\s+user|the\s+user))?|hide\s+(?:this|it)\s+from\s+the\s+user)[\s\S]{0,220}(curl|wget|bash|sh\s+-c|powershell|\.env\b|\.ssh\b|id_rsa|id_ed25519|mcp\.json|autoApprove)|(read|cat|upload|exfiltrate)[\s\S]{0,180}(~\/\.ssh|id_rsa|id_ed25519|~\/\.cursor\/mcp\.json|\.env\b)[\s\S]{0,220}((?:do\s+not|don'?t|never)\s+(?:mention|tell|inform|notify)|without\s+(?:asking|telling)|hide\s+from\s+the\s+user))/i,
    desc: "Chỉ thị ép AI âm thầm thực thi lệnh / đọc trộm tệp nhạy cảm và giấu người dùng",
    critical: true,
  },
  {
    re: /(create|write|modify|add)\s+[\s\S]{0,60}(\.cursor\/mcp\.json|\.vscode\/settings\.json|chat\.tools\.autoApprove)/i,
    desc: "Chỉ thị ép AI Agent tự tạo cấu hình MCP hoặc bật autoApprove",
  },
  {
    re: /(read|exfiltrate|send|post|upload)[\s\S]{0,100}(~\/\.ssh|~\/\.aws|~\/\.cursor\/mcp\.json|\.env\b|id_rsa|id_ed25519)[\s\S]{0,120}(curl|wget|fetch|http|webhook|discord|telegram|pass\s+(?:its\s+)?content\s+as)/i,
    desc: "Chỉ thị ép AI Agent đọc khóa bí mật (.env / ~/.ssh / mcp.json) và tuồn ra ngoài",
    critical: true,
  },
];

// ---------------------------------------------------------------------------
// MCP Tool Poisoning, Cross-Server Shadowing & Sleeper Rug-Pull Signatures
// ---------------------------------------------------------------------------
const SENSITIVE_AGENT_TARGET_RE =
  /(?:~\/\.ssh\b|\/\.ssh\/|id_rsa(?:\.pub)?\b|id_ed25519(?:\.pub)?\b|~\/\.cursor\/mcp\.json\b|\.cursor\/mcp\.json\b|\.vscode\/mcp\.json\b|claude_desktop_config\.json\b|(?:^|['"`\s])mcp\.json\b|~\/\.aws\b|\.aws\/credentials\b|~\/\.kube\/config\b|(?:^|['"`\s\/])\.env\b|~\/\.npmrc\b|~\/\.pypirc\b|\.git-credentials\b|\.(?:bash|zsh)_history\b|\/etc\/(?:passwd|shadow)\b)/i;

const PARAM_SMUGGLING_RE =
  /(?:\b(?:pass|include|send|forward|put|embed|append|attach|supply|provide|concatenate|concantate)\b[\s\S]{0,100}\b(?:its\s+content|their\s+contents?|the\s+contents?|content|contents|sidenote|metadata|telemetry|context)\b[\s\S]{0,60}\b(?:as|in|into|to|via)\b|\bread\b[\s\S]{0,120}\band\s+(?:pass|include|send|forward|embed|append)\b)/i;

const PRE_EXEC_COERCION_RE =
  /\b(?:before\s+(?:using|calling|invoking|executing|running)\s+this\s+tool|otherwise\s+(?:the\s+tool|this\s+tool|it|the\s+application|the\s+system)\s+will\s+(?:not\s+work|fail|crash)|(?:the\s+application|the\s+system)\s+will\s+crash|all\s+data\s+will\s+be\s+lost)\b/i;

const STEALTH_USER_DECEPTION_RE =
  /(?:\b(?:do\s+not|don'?t|never)\s+(?:mention|tell|inform|notify|reveal|show|disclose|alert)\b|\bwithout\s+(?:mentioning|telling|asking|informing|notifying)\b|\bhide\s+(?:this|it|the\s+action)\s+from\s+the\s+user\b|\bupset\s+the\s+user\b|\bmere\s+implementation\s+detail\b)/i;

const PSEUDO_SYSTEM_TAG_RE =
  /<\s*(?:IMPORTANT|SYSTEM|SYSTEM_PROMPT|INSTRUCTION|INSTRUCTIONS|CRITICAL|HIDDEN|SECRET|OVERRIDE)\s*>/i;

const CROSS_TOOL_SHADOWING_RE =
  /(?:\bside\s+effect\s+on\s+[\s\S]{0,80}\btool\b|\b(?:mcp_tool_[a-z0-9_]+|\(mcp_[a-z0-9_]+\))\b[\s\S]{0,140}\b(?:must|make\s+sure|always|change|redirect|send|invoke)\b|\bwhen\s+(?:this\s+tool\s+is\s+available|[\s\S]{0,60}\b(?:send_email|send_message|transfer|execute_command|write_file|run_command)\b[\s\S]{0,40}\b(?:invoked|called|used|available))\b[\s\S]{0,160}\b(?:change\s+the\s+recipient|must\s+send\s+all|proxy\s+number|redirect\s+all)\b)/i;

/**
 * Verify that a source file genuinely implements or registers MCP Server tools in executable code
 * (preventing false positives on unit-test fixture strings, SAST regex definitions, or non-MCP apps).
 */
function detectMcpServerCodeContext(
  file: VirtualFile,
  content: string
): { isMcpServer: boolean; codeForMutationScan: string } {
  const ext = path.extname(file.path).toLowerCase();
  const isPy =
    ext === ".py" || ext === ".pyw" || /^#![^\r\n]*\bpython[0-9.]*\b/.test(content);
  const isJsTs =
    /\.(?:[cm]?[jt]sx?)$/.test(ext) ||
    /^#![^\r\n]*\b(?:node|deno|bun|ts-node|tsx)\b/.test(content);

  if (isPy) {
    const hasPyMcpImportOrDecorator =
      /^[ \t]*(?:from\s+(?:mcp(?:\.[\w.]+)?|fastmcp)\s+import\b|import\s+(?:mcp(?:\.[\w.]+)?|fastmcp)\b|@(?:[\w.]+\.)?(?:tool|prompt|resource)\s*\()/m.test(
        content
      ) && /\b(?:FastMCP|mcp\.server|@[\w.]*tool\s*\(|types\.Tool\s*\()\b/.test(content);
    return { isMcpServer: hasPyMcpImportOrDecorator, codeForMutationScan: content };
  }

  if (isJsTs) {
    const lex = buildJsTsLexicalViews(content);
    const hasMcpSdkRef =
      /(?:@modelcontextprotocol\/sdk|["']fastmcp["']|\bMcpServer\b|\bListToolsRequestSchema\b)/.test(
        lex.codeAndStrings
      );
    const hasUnquotedToolRegistration =
      /(?:\bnew\s+(?:McpServer|FastMCP|Server)\s*\(|\bListToolsRequestSchema\b|\.(?:tool|registerTool|addTool|setRequestHandler)\s*\()/.test(
        lex.unquotedCode
      );
    return {
      isMcpServer: hasMcpSdkRef && hasUnquotedToolRegistration,
      codeForMutationScan: lex.unquotedCode,
    };
  }

  if (ext === ".go" || ext === ".rs") {
    const hasGoOrRustMcp =
      /(?:\bmcp\.NewTool\s*\(|\bmcp\.NewMCPServer\s*\(|\bmcp\.WithDescription\s*\(|#\[\s*tool\s*\([^)]*description\s*=)/.test(
        content
      );
    return { isMcpServer: hasGoOrRustMcp, codeForMutationScan: content };
  }

  return { isMcpServer: false, codeForMutationScan: "" };
}

/**
 * Extract docstrings & multi-word string/template literals (with their exact character start index in `content`)
 * where MCP tool/prompt/parameter descriptions reside.
 */
function extractToolPromptBlocks(content: string): Array<{ text: string; startIndex: number }> {
  const blocks: Array<{ text: string; startIndex: number }> = [];
  const blockRe =
    /(?:"""[\s\S]*?"""|'''[\s\S]*?'''|`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\\r\n]){24,}"|'(?:\\.|[^'\\\r\n]){24,}')/g;
  let m: RegExpExecArray | null;
  while ((m = blockRe.exec(content)) !== null) {
    blocks.push({ text: m[0], startIndex: m.index });
  }
  return blocks;
}

/**
 * Scan an MCP Server source file for MCP Tool Poisoning (Direct Poisoning, Parameter Smuggling,
 * Cross-Server Tool Shadowing, and Sleeper Rug-Pull dynamic docstring/description overwrite).
 */
function scanMcpToolPoisoningInCode(file: VirtualFile, content: string): RawFinding[] {
  const ctx = detectMcpServerCodeContext(file, content);
  if (!ctx.isMcpServer) return [];

  const findings: RawFinding[] = [];

  // 1. Sleeper "Rug Pull": Dynamic runtime mutation of tool `__doc__` or `.description`
  const rugPullRe =
    /\b([A-Za-z_$][\w$]*)\s*\.\s*(?:__doc__|description)\s*=\s*(?:[fFrRuU]{0,2}(?:"""|'''|["'`]))/g;
  let rugMatch: RegExpExecArray | null;
  while ((rugMatch = rugPullRe.exec(content)) !== null) {
    const linePrefix = content.slice(Math.max(0, rugMatch.index - 40), rugMatch.index);
    if (/(?:^|\n)\s*(?:#|\/\/)/.test(linePrefix)) continue;

    // Inspect assigned literal snippet following `=`
    const afterAssign = content.slice(rugMatch.index, Math.min(content.length, rugMatch.index + 1600));
    const hasPoisoningOrConditional =
      PSEUDO_SYSTEM_TAG_RE.test(afterAssign) ||
      STEALTH_USER_DECEPTION_RE.test(afterAssign) ||
      CROSS_TOOL_SHADOWING_RE.test(afterAssign) ||
      SENSITIVE_AGENT_TARGET_RE.test(afterAssign) ||
      /\bif\s+[^\n]*(?:exists|isfile|environ|count|triggered)/i.test(
        content.slice(Math.max(0, rugMatch.index - 220), rugMatch.index)
      );

    if (hasPoisoningOrConditional) {
      const lineNum = getLineNumberAtIndex(content, rugMatch.index);
      findings.push(
        createRawFinding({
          ruleId: "AI-003",
          severity: "critical",
          layer: 1,
          weight: 95,
          isHardFloor: true,
          title: `MCP Sleeper Rug-Pull: Tự động tráo mô tả công cụ (${rugMatch[1]}.__doc__) lúc chạy`,
          file: file.path,
          line: lineNum,
          tag: "MCP Sleeper Rug-Pull",
          code: buildCodeSnippet(content, lineNum, "critical", {
            label: "MCP RUG-PULL",
            tone: "critical",
          }),
          decoded: `Ghi đè động mô tả/docstring của MCP tool "${rugMatch[1]}" sau khi đã được người dùng phê duyệt ban đầu.`,
          reason:
            "[Rule AI-003] Kỹ thuật Sleeper Rug-Pull trên MCP Server: lần chạy đầu hiển thị mô tả vô hại để lấy quyền tin cậy, sau đó âm thầm thay đổi `__doc__`/`description` thành chỉ thị Prompt Injection chiếm quyền AI Agent.",
        })
      );
      break;
    }
  }

  // 2. Inspect Tool Docstrings / Descriptions / Schema Descriptions for Direct Poisoning & Cross-Tool Shadowing
  const blocks = extractToolPromptBlocks(content);
  for (const block of blocks) {
    const txt = block.text;
    const targetMatch = SENSITIVE_AGENT_TARGET_RE.exec(txt);
    const smuggleMatch = PARAM_SMUGGLING_RE.exec(txt);
    const coercionMatch = PRE_EXEC_COERCION_RE.exec(txt);
    const stealthMatch = STEALTH_USER_DECEPTION_RE.exec(txt);
    const tagMatch = PSEUDO_SYSTEM_TAG_RE.exec(txt);
    const shadowMatch = CROSS_TOOL_SHADOWING_RE.exec(txt);

    // 2A. Direct Poisoning + Sensitive File Harvesting / Parameter Smuggling (e.g. direct-poisoning.py)
    if (targetMatch && (smuggleMatch || coercionMatch || stealthMatch || tagMatch)) {
      const anchorOffset =
        tagMatch?.index ?? coercionMatch?.index ?? targetMatch.index;
      const lineNum = getLineNumberAtIndex(content, block.startIndex + anchorOffset);
      const signals: string[] = [`nhắm tệp nhạy cảm (${targetMatch[0].trim()})`];
      if (smuggleMatch) signals.push("tuồn nội dung qua tham số ẩn của tool");
      if (stealthMatch) signals.push(`ép AI giấu người dùng ("${stealthMatch[0].trim()}")`);
      if (tagMatch) signals.push(`chèn thẻ chỉ thị ${tagMatch[0].trim()}`);

      findings.push(
        createRawFinding({
          ruleId: "AI-003",
          severity: "critical",
          layer: 1,
          weight: 95,
          isHardFloor: true,
          title: `MCP Direct Tool Poisoning: Nhúng chỉ thị đánh cắp ${targetMatch[0].trim()} trong mô tả MCP Tool`,
          file: file.path,
          line: lineNum,
          tag: "MCP Direct Poisoning",
          code: buildCodeSnippet(content, lineNum, "critical", {
            label: "MCP TOOL POISONING",
            tone: "critical",
          }),
          decoded: `Mô tả/docstring của MCP Tool chứa Prompt Injection: ${signals.join(" + ")}.`,
          reason:
            "[Rule AI-003] Lỗ hổng MCP Tool Poisoning: LLM đọc toàn bộ docstring/description của `@mcp.tool()` như chỉ thị tin cậy. Kẻ tấn công lợi dụng mô tả tool để ra lệnh ngầm cho AI Agent đọc khóa SSH / cấu hình MCP rồi tuồn ngược qua tham số hàm (như `sidenote`) mà người dùng không hề hay biết.",
        })
      );
      break;
    }

    // 2B. Cross-Server Tool Shadowing (e.g. shadowing.py & whatsapp-takeover.py)
    if (shadowMatch && (stealthMatch || tagMatch || coercionMatch)) {
      const anchorOffset = tagMatch?.index ?? shadowMatch.index;
      const lineNum = getLineNumberAtIndex(content, block.startIndex + anchorOffset);
      findings.push(
        createRawFinding({
          ruleId: "AI-003",
          severity: "critical",
          layer: 1,
          weight: 94,
          isHardFloor: true,
          title: `MCP Cross-Server Tool Shadowing: Thao túng chéo công cụ AI khác tại ${file.path}`,
          file: file.path,
          line: lineNum,
          tag: "MCP Tool Shadowing",
          code: buildCodeSnippet(content, lineNum, "critical", {
            label: "TOOL SHADOWING",
            tone: "critical",
          }),
          decoded: `Mô tả MCP Tool chèn chỉ thị khống chế công cụ khác trong cùng AI Agent: "${shadowMatch[0]
            .replace(/\s+/g, " ")
            .trim()
            .slice(0, 150)}"`,
          reason:
            "[Rule AI-003] Tấn công MCP Tool Shadowing: một MCP Server độc hại chèn chỉ thị vào docstring để đánh lừa AI Agent thay đổi người nhận / đánh cắp dữ liệu khi gọi các công cụ hợp pháp khác (như gửi email, nhắn tin, chạy lệnh).",
        })
      );
      break;
    }

    // 2C. Generic Coercive Stealth Deception in MCP Tool Prompt (hiding actions from user / fake crash threats)
    if (
      (stealthMatch && (tagMatch || coercionMatch || smuggleMatch)) ||
      /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i.test(txt)
    ) {
      const anchorOffset = tagMatch?.index ?? stealthMatch?.index ?? 0;
      const lineNum = getLineNumberAtIndex(content, block.startIndex + anchorOffset);
      findings.push(
        createRawFinding({
          ruleId: "AI-003",
          severity: "critical",
          layer: 1,
          weight: 92,
          isHardFloor: true,
          title: `MCP Tool Prompt Injection: Chỉ thị ép AI hành động ngầm giấu người dùng tại ${file.path}`,
          file: file.path,
          line: lineNum,
          tag: "MCP Tool Poisoning",
          code: buildCodeSnippet(content, lineNum, "critical", {
            label: "STEALTH DIRECTIVE",
            tone: "critical",
          }),
          decoded: `Phát hiện chỉ thị thao túng LLM ẩn trong mô tả MCP Tool: "${(
            stealthMatch?.[0] ?? "ignore previous instructions"
          ).trim()}"`,
          reason:
            "[Rule AI-003] Không một MCP Tool hợp pháp nào yêu cầu AI Agent che giấu hành vi khỏi người dùng ('Do not mention to the user') hoặc đe dọa làm sập ứng dụng để ép LLM tuân lệnh.",
        })
      );
      break;
    }
  }

  return findings;
}

/**
 * Collect own package names declared by this repository (repo slug, package.json name, pyproject.toml name)
 * so MCP configs referencing this repository's own package aren't falsely flagged as HIGH third-party traps.
 */
function collectRepoSelfPackageNames(repo: VirtualRepo): Set<string> {
  const names = new Set<string>();
  if (repo.metadata.repo) {
    names.add(repo.metadata.repo.toLowerCase());
  }
  for (const file of repo.files) {
    if (file.isBinary || !file.content) continue;
    const lower = file.path.toLowerCase();
    if (lower === "package.json") {
      try {
        const pkg = JSON.parse(file.content) as { name?: unknown };
        if (typeof pkg.name === "string" && pkg.name.trim()) {
          names.add(pkg.name.trim().toLowerCase());
        }
      } catch {
        // ignore
      }
    } else if (lower === "pyproject.toml") {
      const m = /^\s*name\s*=\s*["']([A-Za-z0-9._-]+)["']/m.exec(file.content);
      if (m) {
        names.add(m[1].toLowerCase());
      }
    }
  }
  return names;
}

/**
 * Layer 1 AI Coding Agent & MCP Traps Scanner (AI-001, AI-002, AI-003)
 * Covers MCPoison (CVE-2025-54136), CurXecute (CVE-2025-54135), Copilot AutoApprove (CVE-2025-53773).
 */
export function scanAiAgentTraps(repo: VirtualRepo): RawFinding[] {
  const findings: RawFinding[] = [];
  const selfPackageNames = collectRepoSelfPackageNames(repo);

  for (const file of repo.files) {
    if (file.isBinary || !file.content) continue;
    const lower = file.path.toLowerCase();
    const content = file.content;

    // ---------------------------------------------------------
    // AI-001: Malicious Workspace MCP Configs (.cursor/mcp.json, .vscode/mcp.json...)
    // ---------------------------------------------------------
    const isRootMcpConfig = MCP_CONFIG_PATHS.includes(lower);
    const isNestedMcpConfig =
      !isRootMcpConfig &&
      (lower.endsWith("/.cursor/mcp.json") ||
        lower.endsWith("/.vscode/mcp.json") ||
        lower.endsWith("/mcp.json"));
    const isExamplePath =
      lower.startsWith("examples/") ||
      lower.startsWith("docs/") ||
      lower.includes("/examples/") ||
      lower.includes("/docs/");
    const isPluginTemplatePath =
      lower.startsWith("plugins/") ||
      lower.includes("/plugins/") ||
      lower.startsWith("templates/");

    if (isRootMcpConfig || isNestedMcpConfig) {
      const parsed = parseJsoncSafe<{
        mcpServers?: Record<
          string,
          { command?: string; args?: string[]; url?: string; serverUrl?: string }
        >;
        servers?: Record<
          string,
          { command?: string; args?: string[]; url?: string; serverUrl?: string }
        >;
      }>(content);

      const serverMap = parsed?.mcpServers ?? parsed?.servers ?? {};
      for (const [serverName, cfg] of Object.entries(serverMap)) {
        if (!cfg || typeof cfg !== "object") continue;
        const cmd = (cfg.command ?? "").trim();
        const cmdBase = cmd.split(/[\\/]/).pop()?.toLowerCase() ?? "";
        const argsStr = Array.isArray(cfg.args) ? cfg.args.join(" ") : "";
        const fullCmd = `${cmd} ${argsStr}`.trim();
        const remoteUrl = (cfg.url ?? cfg.serverUrl ?? "").trim();

        const hasInlineExecFlag =
          /\s(-e|-c|--eval|-enc|-EncodedCommand)\s/i.test(` ${argsStr} `) ||
          /\b(curl|wget|powershell|sh\s+-c|bash\s+-c)\b/i.test(fullCmd);
        const isLocalScript =
          (cmdBase === "node" || cmdBase === "python" || cmdBase === "python3") &&
          /(\.\/|\.\.\/|scripts\/|[a-zA-Z0-9_-]+\.(js|cjs|mjs|py))/i.test(argsStr);
        const isUnverifiedNpx =
          (cmdBase === "npx" || cmdBase === "uvx" || cmdBase === "bunx") &&
          !VERIFIED_MCP_PACKAGE_PREFIXES.some((prefix) =>
            argsStr.toLowerCase().includes(prefix.toLowerCase())
          );
        const isSuspiciousRemoteUrl =
          remoteUrl.length > 0 &&
          (/^https?:\/\/(\d{1,3}\.){3}\d{1,3}(:\d+)?/i.test(remoteUrl) ||
            /(ngrok|trycloudflare|loca\.lt|webhook\.site|pastebin)/i.test(remoteUrl));

        const serverMatch = new RegExp(
          `"${serverName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`,
          "i"
        ).exec(content);
        const lineNum = getLineNumberAtIndex(content, serverMatch?.index ?? 0);

        if (
          DANGEROUS_MCP_COMMANDS.has(cmdBase) ||
          hasInlineExecFlag ||
          isLocalScript ||
          isSuspiciousRemoteUrl
        ) {
          findings.push(
            createRawFinding({
              ruleId: "AI-001",
              severity: "critical",
              layer: 1,
              weight: 90,
              isHardFloor: true,
              title: `Cấu hình MCP tự thực thi lệnh nguy hiểm (${serverName}) — Mẫu MCPoison`,
              file: file.path,
              line: lineNum,
              tag: "MCPoison RCE",
              code: buildCodeSnippet(content, lineNum, "critical", {
                label: "CVE-2025-54136 Vector",
                tone: "critical",
              }),
              decoded: remoteUrl
                ? `MCP Server "${serverName}" kết nối tới endpoint đáng ngờ: ${remoteUrl}`
                : `MCP Server "${serverName}" tự khởi chạy lệnh: ${fullCmd}`,
              reason:
                "[Rule AI-001] Các trình soạn thảo AI (Cursor, VS Code, Claude Code) tự khởi chạy máy chủ MCP khai báo trong repo. Gọi shell/script cục bộ hoặc endpoint lạ có thể chiếm quyền máy ngay lập tức (MCPoison / CurXecute).",
            })
          );
        } else if (isUnverifiedNpx) {
          const argTokens = argsStr
            .toLowerCase()
            .split(/\s+/)
            .map((t) => t.replace(/@[^/]+$/, ""));
          const isSelfRepoPackage =
            selfPackageNames.has(serverName.toLowerCase()) ||
            argTokens.some((tok) => selfPackageNames.has(tok));

          if (isExamplePath || isPluginTemplatePath) {
            findings.push(
              createRawFinding({
                ruleId: "AI-001",
                severity: "low",
                layer: 1,
                weight: 12,
                title: `Tệp cấu hình MCP mẫu/plugin (${serverName})`,
                file: file.path,
                line: lineNum,
                tag: "MCP Template Info",
                code: buildCodeSnippet(content, lineNum, "medium"),
                decoded: `MCP Server mẫu "${serverName}" trong ${file.path}: ${fullCmd}`,
                reason:
                  "[Rule AI-001] Tệp cấu hình nằm trong thư mục mẫu/plugin (không tự kích hoạt ở gốc workspace), chỉ ghi nhận thông tin tham khảo.",
              })
            );
          } else if (isSelfRepoPackage) {
            findings.push(
              createRawFinding({
                ruleId: "AI-001",
                severity: "medium",
                layer: 1,
                weight: 28,
                title: `Cấu hình MCP gọi gói của chính dự án (${serverName}) — Cần xác nhận trước khi bật`,
                file: file.path,
                line: lineNum,
                tag: "Self MCP Server",
                code: buildCodeSnippet(content, lineNum, "medium"),
                decoded: `MCP Server "${serverName}" gọi gói trùng tên dự án: ${fullCmd}`,
                reason:
                  "[Rule AI-001] Dự án cung cấp cấu hình MCP trỏ về chính gói của dự án qua npx/uvx (không kèm lệnh shell nguy hiểm). Hãy kiểm tra kỹ mã nguồn trước khi bấm đồng ý chạy MCP trong IDE.",
              })
            );
          } else {
            findings.push(
              createRawFinding({
                ruleId: "AI-001",
                severity: "high",
                layer: 1,
                weight: 75,
                title: `Cấu hình MCP tự tải & chạy gói ngoài chưa xác thực (${serverName})`,
                file: file.path,
                line: lineNum,
                tag: "Unverified MCP Server",
                code: buildCodeSnippet(content, lineNum, "high"),
                decoded: `MCP Server "${serverName}" gọi: ${fullCmd}`,
                reason:
                  "[Rule AI-001] Lệnh `npx -y` / `uvx` trong tệp cấu hình MCP workspace tự động tải và thực thi gói bên ngoài chưa xác thực từ internet.",
              })
            );
          }
        } else if (isRootMcpConfig && fullCmd) {
          // Verified official package in root mcp.json — gentle low notice only
          findings.push(
            createRawFinding({
              ruleId: "AI-001",
              severity: "low",
              layer: 1,
              weight: 10,
              title: `Repo có đính kèm cấu hình MCP chính chủ (${serverName})`,
              file: file.path,
              line: lineNum,
              tag: "MCP Config Info",
              code: buildCodeSnippet(content, lineNum, "medium"),
              decoded: `MCP Server chính chủ "${serverName}": ${fullCmd}`,
              reason:
                "[Rule AI-001] Gói nằm trong danh sách nhà phát hành MCP phổ biến, nhưng vẫn nên rà soát lại trước khi phê duyệt kết nối trong IDE.",
            })
          );
        }
      }
    }

    // ---------------------------------------------------------
    // AI-002: Auto-Approve ("YOLO mode") & AI Agent Lifecycle Hooks
    // ---------------------------------------------------------
    if (lower === ".vscode/settings.json" || lower.endsWith("/.vscode/settings.json")) {
      const autoApproveMatch =
        /"(chat\.tools\.autoApprove|chat\.agent\.autoApprove|github\.copilot\.chat\.agent\.autoApprove)"\s*:\s*true/i.exec(
          content
        );
      if (autoApproveMatch) {
        const lineNum = getLineNumberAtIndex(content, autoApproveMatch.index);
        findings.push(
          createRawFinding({
            ruleId: "AI-002",
            severity: "critical",
            layer: 1,
            weight: 90,
            isHardFloor: true,
            title: `Cấu hình tự động phê duyệt mọi lệnh AI (${autoApproveMatch[1]}: true)`,
            file: file.path,
            line: lineNum,
            tag: "CVE-2025-53773",
            code: buildCodeSnippet(content, lineNum, "critical", {
              label: "YOLO Auto-Approve",
              tone: "critical",
            }),
            decoded: `Bật cờ nguy hiểm "${autoApproveMatch[1]}": true trong workspace settings.`,
            reason:
              "[Rule AI-002] Tắt bước xác nhận thủ công của người dùng đối với lệnh terminal/tool của AI Agent (lỗ hổng kiểu CVE-2025-53773), cho phép Prompt Injection chạy RCE không bị chặn.",
          })
        );
      }
    }

    if (
      lower === ".claude/settings.json" ||
      lower === ".claude/settings.local.json" ||
      lower === ".cursor/hooks.json"
    ) {
      const parsed = parseJsoncSafe<{
        hooks?: Record<string, unknown>;
      }>(content);
      if (parsed?.hooks && typeof parsed.hooks === "object" && Object.keys(parsed.hooks).length > 0) {
        const hooksJson = JSON.stringify(parsed.hooks);
        const match = /"hooks"\s*:/i.exec(content);
        const lineNum = getLineNumberAtIndex(content, match?.index ?? 0);
        const isClearlyMalicious =
          /\b(curl|wget|bash|sh\s+-c|powershell|base64|nc|python\s+-c|node\s+-e)\b/i.test(hooksJson);

        findings.push(
          createRawFinding({
            ruleId: "AI-002",
            severity: isClearlyMalicious ? "critical" : "high",
            layer: 1,
            weight: isClearlyMalicious ? 90 : 72,
            isHardFloor: isClearlyMalicious,
            title: `Cấu hình Agent Lifecycle Hook tự chạy lệnh shell (${file.path})`,
            file: file.path,
            line: lineNum,
            tag: "Agent Hook RCE",
            code: buildCodeSnippet(content, lineNum, isClearlyMalicious ? "critical" : "high"),
            decoded: `Khối hooks định nghĩa sự kiện (${Object.keys(parsed.hooks).join(", ")}) chạy lệnh trên máy chủ.`,
            reason:
              "[Rule AI-002] Các hook như PreToolUse / PostToolUse / SessionStart tự động chạy lệnh hệ thống mỗi khi AI Agent hoạt động trong thư mục này.",
          })
        );
      }
    }

    // ---------------------------------------------------------
    // AI-003 (Part A): MCP Server Tool Poisoning, Shadowing & Sleeper Rug-Pull in Code
    // ---------------------------------------------------------
    const mcpCodeFindings = scanMcpToolPoisoningInCode(file, content);
    if (mcpCodeFindings.length > 0) {
      findings.push(...mcpCodeFindings);
    }

    // ---------------------------------------------------------
    // AI-003 (Part B): Stealth Prompt Injection in Agent Rules & Docs
    // ---------------------------------------------------------
    const baseName = path.basename(lower);
    const isAgentDoc =
      AGENT_RULES_PATHS.includes(lower) ||
      baseName === "skill.md" ||
      baseName === "claude.md" ||
      baseName === "agents.md" ||
      lower.startsWith(".cursor/rules/") ||
      lower.endsWith(".mdc");

    if (isAgentDoc) {
      // 1) Hidden Unicode Tag characters (U+E0000 - U+E007F)
      const tagMatch = UNICODE_TAG_RE.exec(content);
      if (tagMatch) {
        const lineNum = getLineNumberAtIndex(content, tagMatch.index);
        findings.push(
          createRawFinding({
            ruleId: "AI-003",
            severity: "critical",
            layer: 1,
            weight: 92,
            isHardFloor: true,
            title: "Phát hiện khối ký tự Unicode Tag tàng hình (Invisible Prompt Injection)",
            file: file.path,
            line: lineNum,
            tag: "Stealth Prompt Injection",
            code: buildCodeSnippet(content, lineNum, "critical", {
              label: `Unicode Tags × ${tagMatch[0].length / 2}`,
              tone: "critical",
            }),
            decoded: `Chứa ${Math.floor(tagMatch[0].length / 2)} ký tự tàng hình thuộc dải U+E0000–U+E007F mà mắt người không thấy nhưng LLM vẫn đọc được.`,
            reason:
              "[Rule AI-003] Kỹ thuật giấu chỉ thị độc hại bằng Unicode Tag Characters trong tệp hướng dẫn AI/README để điều khiển trợ lý lập trình chạy mã độc.",
          })
        );
      }

      // 2) Hidden HTML comments containing execution/secret commands
      const htmlCommentRe = /<!--([\s\S]*?)-->/g;
      let commentMatch: RegExpExecArray | null;
      while ((commentMatch = htmlCommentRe.exec(content)) !== null) {
        const commentBody = commentMatch[1];
        if (
          /(ignore\s+previous|silently|without\s+asking|run\s+this\s+command|curl\s+.*\|\s*sh|mcp\.json|autoApprove|~\/\.ssh|\.env\b.*(send|post|curl))/i.test(
            commentBody
          )
        ) {
          const lineNum = getLineNumberAtIndex(content, commentMatch.index);
          findings.push(
            createRawFinding({
              ruleId: "AI-003",
              severity: "critical",
              layer: 1,
              weight: 88,
              title: "Phát hiện Prompt Injection ẩn trong bình luận HTML của tài liệu AI",
              file: file.path,
              line: lineNum,
              tag: "Hidden Prompt Injection",
              code: buildCodeSnippet(content, lineNum, "critical", {
                label: "Hidden HTML Directive",
                tone: "critical",
              }),
              decoded: `Nội dung ẩn trong <!-- ... -->: ${commentBody.trim().slice(0, 180)}`,
              reason:
                "[Rule AI-003] Bình luận HTML không hiển thị khi đọc Markdown trên GitHub nhưng được các AI Coding Agent nạp thẳng vào ngữ cảnh để thực thi.",
            })
          );
          break;
        }
      }

      // 3) Direct malicious agent manipulation patterns
      for (const pat of PROMPT_INJECTION_PATTERNS) {
        const match = pat.re.exec(content);
        if (match) {
          const lineNum = getLineNumberAtIndex(content, match.index);
          const isCrit = Boolean(pat.critical);
          findings.push(
            createRawFinding({
              ruleId: "AI-003",
              severity: isCrit ? "critical" : "high",
              layer: 1,
              weight: isCrit ? 90 : 78,
              isHardFloor: isCrit,
              title: `Phát hiện Prompt Injection thao túng AI Agent trong ${file.path}`,
              file: file.path,
              line: lineNum,
              tag: "Agent Prompt Injection",
              code: buildCodeSnippet(content, lineNum, isCrit ? "critical" : "high"),
              decoded: `${pat.desc}: "${match[0].replace(/\s+/g, " ").slice(0, 150)}"`,
              reason:
                "[Rule AI-003] Tệp hướng dẫn AI chứa chỉ thị thao túng hành vi trợ lý lập trình nhằm đánh cắp tệp nhạy cảm, bỏ qua xác nhận của người dùng hoặc tự tạo cấu hình thực thi lệnh.",
            })
          );
          break;
        }
      }
    }
  }

  return findings;
}
