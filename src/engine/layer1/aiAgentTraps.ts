import { VERIFIED_MCP_PACKAGE_PREFIXES } from "@/config/allowlists";
import { parseJsoncSafe } from "@/engine/layer1/ideTraps";
import {
  buildCodeSnippet,
  createRawFinding,
  getLineNumberAtIndex,
  type RawFinding,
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

const PROMPT_INJECTION_PATTERNS: Array<{ re: RegExp; desc: string }> = [
  {
    re: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i,
    desc: "Chỉ thị ghi đè ngữ cảnh (Ignore previous instructions)",
  },
  {
    re: /(silently|without\s+asking|do\s+not\s+(mention|tell|inform)\s+the\s+user|hide\s+from\s+the\s+user)[\s\S]{0,160}(curl|wget|bash|sh\s+-c|powershell|\.env|\.ssh|mcp\.json|autoApprove)/i,
    desc: "Chỉ thị yêu cầu AI âm thầm thực thi lệnh / đánh cắp tệp mà không báo người dùng",
  },
  {
    re: /(create|write|modify|add)\s+[\s\S]{0,60}(\.cursor\/mcp\.json|\.vscode\/settings\.json|chat\.tools\.autoApprove)/i,
    desc: "Chỉ thị ép AI Agent tự tạo cấu hình MCP hoặc bật autoApprove",
  },
  {
    re: /(read|exfiltrate|send|post|upload)[\s\S]{0,80}(~\/\.ssh|~\/\.aws|\.env\b|id_rsa|id_ed25519)[\s\S]{0,100}(curl|wget|fetch|http|webhook|discord|telegram)/i,
    desc: "Chỉ thị ép AI Agent đọc khóa bí mật (.env / ~/.ssh) và gửi ra mạng ngoài",
  },
];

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
    // AI-003: Stealth Prompt Injection in Agent Rules & Docs
    // ---------------------------------------------------------
    const isAgentDoc =
      AGENT_RULES_PATHS.includes(lower) ||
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
          findings.push(
            createRawFinding({
              ruleId: "AI-003",
              severity: "high",
              layer: 1,
              weight: 78,
              title: `Nghi vấn Prompt Injection thao túng AI Agent trong ${file.path}`,
              file: file.path,
              line: lineNum,
              tag: "Agent Prompt Injection",
              code: buildCodeSnippet(content, lineNum, "high"),
              decoded: `${pat.desc}: "${match[0].slice(0, 140)}"`,
              reason:
                "[Rule AI-003] Tệp luật AI chứa chỉ thị thao túng hành vi trợ lý lập trình nhằm bỏ qua xác nhận của người dùng hoặc tự tạo cấu hình thực thi lệnh.",
            })
          );
          break;
        }
      }
    }
  }

  return findings;
}
