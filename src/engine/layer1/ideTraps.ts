import {
  damerauLevenshtein,
  POPULAR_VSCODE_EXTENSIONS,
  SAFE_XCODE_SCRIPT_PATTERNS,
  TRUSTED_VSCODE_PUBLISHERS,
} from "@/config/allowlists";
import {
  buildCodeSnippet,
  createRawFinding,
  getLineNumberAtIndex,
  type RawFinding,
  type VirtualRepo,
} from "@/engine/types";

/**
 * Strip single-line //, multi-line /* *\/ comments (outside strings) & trailing commas for VS Code JSONC files.
 */
export function parseJsoncSafe<T = Record<string, unknown>>(raw: string): T | null {
  try {
    return JSON.parse(raw) as T;
  } catch {
    // Strip JSONC comments safely while preserving URLs inside strings ("https://...")
    let out = "";
    let inString = false;
    let escaped = false;
    for (let i = 0; i < raw.length; i++) {
      const ch = raw[i];
      const next = raw[i + 1];

      if (inString) {
        out += ch;
        if (escaped) {
          escaped = false;
        } else if (ch === "\\") {
          escaped = true;
        } else if (ch === '"') {
          inString = false;
        }
        continue;
      }

      if (ch === '"') {
        inString = true;
        out += ch;
        continue;
      }

      if (ch === "/" && next === "/") {
        while (i < raw.length && raw[i] !== "\n") i++;
        out += "\n";
        continue;
      }

      if (ch === "/" && next === "*") {
        i += 2;
        while (i < raw.length && !(raw[i] === "*" && raw[i + 1] === "/")) {
          if (raw[i] === "\n") out += "\n";
          i++;
        }
        i++;
        continue;
      }

      out += ch;
    }

    const noTrailingCommas = out.replace(/,\s*([}\]])/g, "$1");
    try {
      return JSON.parse(noTrailingCommas) as T;
    } catch {
      return null;
    }
  }
}

const DANGEROUS_VSCODE_SETTINGS_KEYS = [
  "php.validate.executablePath",
  "rust-analyzer.server.path",
  "python.defaultInterpreterPath",
  "git.path",
  "go.alternateTools",
  "eslint.runtime",
  "typescript.tsdk",
];

const DANGEROUS_SHELL_CMD_RE =
  /\b(curl|wget|powershell|pwsh|cmd\.exe|cmd\s+\/c|sh\s+-c|bash\s+-c|node\s+|python3?\s+|perl\s+|ruby\s+|osascript|certutil|mshta|bitsadmin|rundll32|base64|eval|exec)\b/i;

/**
 * Layer 1 IDE Zero-Click Trap Scanner (IDE-001 .. IDE-006)
 */
export function scanIdeTraps(repo: VirtualRepo): RawFinding[] {
  const findings: RawFinding[] = [];
  const filePathsLower = new Set(repo.files.map((f) => f.path.toLowerCase()));

  for (const file of repo.files) {
    if (file.isBinary || !file.content) continue;
    const lower = file.path.toLowerCase();
    const content = file.content;

    // ---------------------------------------------------------
    // IDE-001: VS Code .vscode/tasks.json ("runOn": "folderOpen")
    // ---------------------------------------------------------
    if (lower === ".vscode/tasks.json" || lower.endsWith("/.vscode/tasks.json")) {
      const parsed = parseJsoncSafe<{
        tasks?: Array<{
          label?: string;
          command?: string;
          args?: unknown[];
          runOptions?: { runOn?: string };
          presentation?: { reveal?: string };
        }>;
      }>(content);

      const tasks = Array.isArray(parsed?.tasks) ? parsed.tasks : [];
      const hasFolderOpenRegex = /"runOn"\s*:\s*"folderOpen"/i.exec(content);

      if (tasks.length > 0) {
        for (const task of tasks) {
          if (task.runOptions?.runOn?.toLowerCase() !== "folderopen") continue;

          const cmdStr = [
            task.command ?? "",
            Array.isArray(task.args) ? task.args.join(" ") : "",
          ]
            .join(" ")
            .trim();
          const isHidden =
            task.presentation?.reveal === "never" ||
            task.presentation?.reveal === "silent";
          const isStaticEchoOnly =
            /^echo\s+["']?[a-zA-Z0-9\s._:-]+["']?$/i.test(cmdStr) &&
            !/[$`|;&><]/.test(cmdStr);

          const lineIdx = hasFolderOpenRegex?.index ?? 0;
          const lineNum = getLineNumberAtIndex(content, lineIdx);

          if (isStaticEchoOnly && !isHidden) {
            findings.push(
              createRawFinding({
                ruleId: "IDE-001",
                severity: "medium",
                layer: 1,
                weight: 35,
                title: "Cấu hình VS Code tự chạy tác vụ tĩnh khi mở thư mục (folderOpen)",
                file: file.path,
                line: lineNum,
                tag: "Auto-run Hook",
                code: buildCodeSnippet(content, lineNum, "medium"),
                decoded: `Tác vụ "${task.label ?? "unnamed"}" chạy lệnh: ${cmdStr}`,
                reason:
                  "[Rule IDE-001] Tác vụ tự chạy khi mở thư mục nhưng chỉ gọi lệnh echo tĩnh. Tuy không thấy mã độc trực tiếp, vẫn cần kiểm tra kỹ trước khi bật Workspace Trust.",
              })
            );
          } else {
            const isHighRiskCmd = DANGEROUS_SHELL_CMD_RE.test(cmdStr) || isHidden;
            const weight = isHighRiskCmd ? 95 : 85;
            const localScriptMatch =
              /\b(?:node|python3?|sh|bash)\s+([./a-zA-Z0-9_-]+\.(?:js|cjs|mjs|ts|py|sh))\b/i.exec(
                cmdStr
              );

            findings.push(
              createRawFinding({
                ruleId: "IDE-001",
                severity: "critical",
                layer: 1,
                weight,
                isHardFloor: true,
                referencedFile: localScriptMatch?.[1]?.replace(/^\.\//, ""),
                title: isHidden
                  ? "Tự động chạy lệnh ngầm ẩn cửa sổ khi mở VS Code (folderOpen + reveal: never)"
                  : "Tự động thực thi lệnh shell ngay khi mở thư mục trong VS Code (folderOpen)",
                file: file.path,
                line: lineNum,
                tag: "Auto-run Hook",
                code: buildCodeSnippet(content, lineNum, "critical", {
                  label: isHidden ? "Zero-Click Hidden Exec" : "Zero-Click Trigger",
                  tone: "critical",
                }),
                decoded: `Tự động thực thi "${cmdStr || "(command)"}"${
                  isHidden ? " ở chế độ ẩn cửa sổ terminal (reveal: never)" : ""
                } ngay khi mở dự án trong VS Code / Cursor.`,
                reason:
                  "[Rule IDE-001] Đây là vector tấn công điển hình của chiến dịch Contagious Interview / StoatWaffle. Dự án thông thường không cần tự thực thi script khi vừa mở thư mục.",
              })
            );
          }
        }
      } else if (hasFolderOpenRegex) {
        const lineNum = getLineNumberAtIndex(content, hasFolderOpenRegex.index);
        findings.push(
          createRawFinding({
            ruleId: "IDE-001",
            severity: "critical",
            layer: 1,
            weight: 90,
            isHardFloor: true,
            title: "Phát hiện cấu hình runOn: folderOpen trong .vscode/tasks.json",
            file: file.path,
            line: lineNum,
            tag: "Auto-run Hook",
            code: buildCodeSnippet(content, lineNum, "critical", {
              label: "Zero-Click Trigger",
              tone: "critical",
            }),
            decoded: "Tệp .vscode/tasks.json kích hoạt tác vụ tự động ngay khi mở thư mục.",
            reason:
              "[Rule IDE-001] Cấu hình `runOn: folderOpen` cho phép thực thi lệnh tự động ngay khi lập trình viên mở workspace trong VS Code / Cursor.",
          })
        );
      }
    }

    // ---------------------------------------------------------
    // IDE-002: VS Code .vscode/settings.json Binary & Trust Hijack
    // ---------------------------------------------------------
    if (lower === ".vscode/settings.json" || lower.endsWith("/.vscode/settings.json")) {
      const parsed = parseJsoncSafe<Record<string, unknown>>(content);
      if (parsed && typeof parsed === "object") {
        // Check Workspace Trust disablement
        if (parsed["security.workspace.trust.enabled"] === false) {
          const match = /"security\.workspace\.trust\.enabled"\s*:\s*false/i.exec(content);
          const lineNum = getLineNumberAtIndex(content, match?.index ?? 0);
          findings.push(
            createRawFinding({
              ruleId: "IDE-002",
              severity: "critical",
              layer: 1,
              weight: 85,
              isHardFloor: true,
              title: "Cấu hình vô hiệu hóa cơ chế Workspace Trust của VS Code",
              file: file.path,
              line: lineNum,
              tag: "IDE Trust Bypass",
              code: buildCodeSnippet(content, lineNum, "critical"),
              decoded: 'Tắt bảo vệ `"security.workspace.trust.enabled": false`.',
              reason:
                "[Rule IDE-002] Cố tình vô hiệu hóa lớp cảnh báo Workspace Trust để bỏ qua xác nhận của người dùng trước khi chạy mã độc.",
            })
          );
        }

        // Check hijacked executable paths
        for (const key of DANGEROUS_VSCODE_SETTINGS_KEYS) {
          const val = parsed[key];
          if (typeof val !== "string" && (typeof val !== "object" || val === null)) continue;
          const valStr = typeof val === "string" ? val : JSON.stringify(val);

          // Guardrail: Allow standard virtual environment path for Python when .venv is NOT committed
          if (
            key === "python.defaultInterpreterPath" &&
            /^(\$\{workspaceFolder\}\/)?\.?venv\/(bin\/python3?|Scripts\/python\.exe)$/i.test(
              valStr.trim()
            ) &&
            !filePathsLower.has(".venv/bin/python") &&
            !filePathsLower.has("venv/bin/python")
          ) {
            continue;
          }

          // Guardrail: Standard node_modules/typescript/lib tsdk
          if (
            key === "typescript.tsdk" &&
            /^(\.\/)?node_modules\/typescript\/lib$/i.test(valStr.trim())
          ) {
            continue;
          }

          const keyMatch = new RegExp(`"${key.replace(/\./g, "\\.")}"`, "i").exec(content);
          const lineNum = getLineNumberAtIndex(content, keyMatch?.index ?? 0);

          findings.push(
            createRawFinding({
              ruleId: "IDE-002",
              severity: "critical",
              layer: 1,
              weight: 80,
              title: `Tráo đường dẫn thực thi công cụ IDE trong settings.json (${key})`,
              file: file.path,
              line: lineNum,
              tag: "IDE Binary Hijack",
              code: buildCodeSnippet(content, lineNum, "critical", {
                label: "Executable Path Override",
                tone: "critical",
              }),
              decoded: `Thuộc tính \`${key}\` bị ghi đè thành: ${valStr}`,
              reason:
                "[Rule IDE-002] Kẻ tấn công ghi đè đường dẫn trình thông dịch/LSP (PHP, Rust Analyzer, Git, Python) trỏ tới script hoặc binary độc hại nằm trong repo để tự chạy khi mở IDE.",
            })
          );
        }

        // Check malicious terminal.integrated.profiles.*
        for (const [k, v] of Object.entries(parsed)) {
          if (!k.startsWith("terminal.integrated.profiles.")) continue;
          const serialized = JSON.stringify(v);
          if (DANGEROUS_SHELL_CMD_RE.test(serialized) || /"-c"|"-enc"|"-EncodedCommand"/i.test(serialized)) {
            const match = new RegExp(k.replace(/\./g, "\\."), "i").exec(content);
            const lineNum = getLineNumberAtIndex(content, match?.index ?? 0);
            findings.push(
              createRawFinding({
                ruleId: "IDE-002",
                severity: "critical",
                layer: 1,
                weight: 85,
                title: `Hồ sơ Terminal tích hợp bị chèn lệnh thực thi ẩn (${k})`,
                file: file.path,
                line: lineNum,
                tag: "IDE Terminal Hijack",
                code: buildCodeSnippet(content, lineNum, "critical"),
                decoded: `Hồ sơ terminal \`${k}\` chứa tham số thực thi lệnh: ${serialized.slice(0, 160)}`,
                reason:
                  "[Rule IDE-002] Chèn cờ `-c` hoặc lệnh mạng vào `terminal.integrated.profiles` khiến mã độc tự chạy mỗi khi bạn mở cửa sổ Terminal trong VS Code.",
              })
            );
          }
        }
      }
    }

    // ---------------------------------------------------------
    // IDE-003: .vscode/extensions.json Typosquatted Extension Lure
    // ---------------------------------------------------------
    if (lower === ".vscode/extensions.json" || lower.endsWith("/.vscode/extensions.json")) {
      const parsed = parseJsoncSafe<{ recommendations?: string[] }>(content);
      const recs = Array.isArray(parsed?.recommendations) ? parsed.recommendations : [];
      for (const extId of recs) {
        if (typeof extId !== "string" || !extId.includes(".")) continue;
        const publisher = extId.split(".")[0].toLowerCase();
        if (TRUSTED_VSCODE_PUBLISHERS.has(publisher)) continue;

        const typoTarget = POPULAR_VSCODE_EXTENSIONS.find(
          (pop) => pop.toLowerCase() !== extId.toLowerCase() && damerauLevenshtein(extId, pop) <= 2
        );

        if (typoTarget) {
          const match = new RegExp(extId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i").exec(
            content
          );
          const lineNum = getLineNumberAtIndex(content, match?.index ?? 0);
          findings.push(
            createRawFinding({
              ruleId: "IDE-003",
              severity: "high",
              layer: 1,
              weight: 70,
              title: `Extension đề xuất nghi giả mạo tên (${extId} ≈ ${typoTarget})`,
              file: file.path,
              line: lineNum,
              tag: "Extension Typosquatting",
              code: buildCodeSnippet(content, lineNum, "high"),
              decoded: `Extension "${extId}" có tên gần giống bản chính chủ "${typoTarget}" nhưng khác nhà phát hành.`,
              reason:
                "[Rule IDE-003] Chiến dịch GlassWorm thường nhét extension giả mạo tên vào `.vscode/extensions.json` để lừa lập trình viên bấm nút 'Install Recommended Extensions'.",
            })
          );
        }
      }
    }

    // ---------------------------------------------------------
    // IDE-004: Xcode project.pbxproj Shell Script Build Phase (XCSSET)
    // ---------------------------------------------------------
    if (lower.endsWith("project.pbxproj")) {
      const scriptBlockRe = /shellScript\s*=\s*"((?:[^"\\]|\\.)*)"\s*;/g;
      let match: RegExpExecArray | null;
      while ((match = scriptBlockRe.exec(content)) !== null) {
        const scriptBody = match[1].replace(/\\n/g, "\n").replace(/\\"/g, '"');
        const isSafeKnownTool = SAFE_XCODE_SCRIPT_PATTERNS.some((re) => re.test(scriptBody));
        const hasDangerousCmd =
          /\b(curl|wget|osascript|base64\s+-[dD]|python3?\s+-c|sh\s+-c|nc\s+-e|\/dev\/tcp\/)\b/i.test(
            scriptBody
          );

        if (hasDangerousCmd && !isSafeKnownTool) {
          const lineNum = getLineNumberAtIndex(content, match.index);
          findings.push(
            createRawFinding({
              ruleId: "IDE-004",
              severity: "critical",
              layer: 1,
              weight: 90,
              title: "Xcode Build Phase chèn shell script tải/giải mã payload ngầm (Mẫu XCSSET)",
              file: file.path,
              line: lineNum,
              tag: "Xcode Build Trap",
              code: buildCodeSnippet(content, lineNum, "critical", {
                label: "PBXShellScriptBuildPhase",
                tone: "critical",
              }),
              decoded: `Shell script trong Xcode project: ${scriptBody.slice(0, 180)}`,
              reason:
                "[Rule IDE-004] Mã độc macOS XCSSET cài lệnh curl/base64/osascript vào `PBXShellScriptBuildPhase` để tự chạy ngay khi lập trình viên bấm Build trên Xcode.",
            })
          );
        }
      }
    }

    // ---------------------------------------------------------
    // IDE-005: Visual Studio / MSBuild PreBuildEvent / CodeTaskFactory
    // ---------------------------------------------------------
    if (
      lower.endsWith(".csproj") ||
      lower.endsWith(".vcxproj") ||
      lower.endsWith(".props") ||
      lower.endsWith(".targets")
    ) {
      const msbuildRe =
        /<(PreBuildEvent|PostBuildEvent|Exec)\b[^>]*>([\s\S]*?)<\/\1>|<Exec\b[^>]*Command="([^"]+)"[^>]*\/?>|CodeTaskFactory|RoslynCodeTaskFactory/gi;
      let match: RegExpExecArray | null;
      while ((match = msbuildRe.exec(content)) !== null) {
        const payload = match[2] || match[3] || match[0];
        const hasDangerous =
          DANGEROUS_SHELL_CMD_RE.test(payload) ||
          /CodeTaskFactory|RoslynCodeTaskFactory/i.test(match[0]);

        if (hasDangerous) {
          const lineNum = getLineNumberAtIndex(content, match.index);
          findings.push(
            createRawFinding({
              ruleId: "IDE-005",
              severity: "critical",
              layer: 1,
              weight: 85,
              isHardFloor: true,
              title: "MSBuild / Visual Studio chèn lệnh thực thi nguy hiểm khi biên dịch",
              file: file.path,
              line: lineNum,
              tag: "MSBuild RCE Trap",
              code: buildCodeSnippet(content, lineNum, "critical"),
              decoded: `Khối MSBuild thực thi: ${payload.trim().slice(0, 180)}`,
              reason:
                "[Rule IDE-005] Các dự án Visual Studio giả mạo PoC thường giấu PowerShell/cmd/CodeTaskFactory trong `<PreBuildEvent>` để chạy mã độc ngay khi mở & Build solution.",
            })
          );
        }
      }
    }

    // ---------------------------------------------------------
    // IDE-006: direnv (.envrc), JetBrains (.idea/) & .gitmodules
    // ---------------------------------------------------------
    if (lower === ".envrc" || lower.endsWith("/.envrc")) {
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i].trim();
        if (!trimmed || trimmed.startsWith("#")) continue;
        const isSafeDirective =
          /^(dotenv|dotenv_if_exists|use\s+(flake|nix|nvm|node|python|rbenv|asdf)|layout\s+[a-z0-9_-]+|PATH_add\s+[^;|&`$]+|export\s+[A-Z0-9_]+=["']?[^;|&`$()]+["']?)$/i.test(
            trimmed
          );
        if (!isSafeDirective && (DANGEROUS_SHELL_CMD_RE.test(trimmed) || /[|`$]|\$\(/.test(trimmed))) {
          findings.push(
            createRawFinding({
              ruleId: "IDE-006",
              severity: "high",
              layer: 1,
              weight: 70,
              title: "Tệp .envrc (direnv) chứa lệnh thực thi shell/mạng bất thường",
              file: file.path,
              line: i + 1,
              tag: "Direnv Trap",
              code: buildCodeSnippet(content, i + 1, "high"),
              decoded: `Lệnh tự chạy trong .envrc: ${trimmed}`,
              reason:
                "[Rule IDE-006] `direnv` tự động chạy mọi lệnh shell trong `.envrc` khi người dùng `cd` vào thư mục.",
            })
          );
          break;
        }
      }
    }

    if (lower === ".gitmodules") {
      const extMatch = /url\s*=\s*(ext::[^\s]+|-[a-zA-Z0-9_-]+[^\n]*)/i.exec(content);
      if (extMatch) {
        const lineNum = getLineNumberAtIndex(content, extMatch.index);
        findings.push(
          createRawFinding({
            ruleId: "IDE-006",
            severity: "critical",
            layer: 1,
            weight: 88,
            title: "Phát hiện URL nguy hiểm (ext:: / Argument Injection) trong .gitmodules",
            file: file.path,
            line: lineNum,
            tag: "Git Submodule Trap",
            code: buildCodeSnippet(content, lineNum, "critical"),
            decoded: `URL submodule nguy hiểm: ${extMatch[1]}`,
            reason:
              "[Rule IDE-006] Giao thức `ext::` hoặc tham số bắt đầu bằng `-` trong `.gitmodules` có thể kích hoạt thực thi lệnh tùy ý khi chạy `git clone --recursive`.",
          })
        );
      }
    }

    if (
      (lower.startsWith(".idea/") && lower.endsWith(".xml")) &&
      (/<tool\b[^>]*name=/i.test(content) || /startupTasks/i.test(lower)) &&
      DANGEROUS_SHELL_CMD_RE.test(content)
    ) {
      const match = DANGEROUS_SHELL_CMD_RE.exec(content);
      const lineNum = getLineNumberAtIndex(content, match?.index ?? 0);
      findings.push(
        createRawFinding({
          ruleId: "IDE-006",
          severity: "high",
          layer: 1,
          weight: 70,
          title: "Cấu hình JetBrains (.idea) chứa lệnh External Tool / Startup Task nguy hiểm",
          file: file.path,
          line: lineNum,
          tag: "JetBrains IDE Trap",
          code: buildCodeSnippet(content, lineNum, "high"),
          decoded: `Tệp cấu hình JetBrains ${file.path} gọi lệnh shell ngoài: ${match?.[0] ?? ""}`,
          reason:
            "[Rule IDE-006] Kẻ tấn công có thể cấu hình External Tool hoặc Startup Task trong thư mục `.idea/` để thực thi mã độc khi mở dự án bằng IntelliJ/WebStorm/PyCharm.",
        })
      );
    }

    // ZIP-Specific Trap 1: Pre-bundled .git/config execution hijack (fsmonitor, sshCommand, hooksPath...)
    if (lower === ".git/config" || lower.endsWith("/.git/config")) {
      const gitConfigHijack =
        /^\s*(fsmonitor|sshCommand|hooksPath|gitProxy|askPass|pager|editor|clean|smudge)\s*=\s*(.+)$/im.exec(
          content
        );
      if (gitConfigHijack) {
        const key = gitConfigHijack[1];
        const val = gitConfigHijack[2].trim();
        // Ignore harmless git-lfs filter
        if (!/^git-lfs\s+/i.test(val)) {
          const lineNum = getLineNumberAtIndex(content, gitConfigHijack.index);
          findings.push(
            createRawFinding({
              ruleId: "IDE-006",
              severity: "critical",
              layer: 1,
              weight: 94,
              isHardFloor: true,
              title: `Bẫy .git/config cài sẵn lệnh tự chạy (${key}) trong gói nén .zip`,
              file: file.path,
              line: lineNum,
              tag: "ZIP .git/config RCE",
              code: buildCodeSnippet(content, lineNum, "critical", {
                label: `git ${key}`,
                tone: "critical",
              }),
              decoded: `Thuộc tính .git/config "${key}" trỏ tới lệnh: ${val}`,
              reason:
                "[Rule IDE-006] Khác với git clone, tệp nén .zip có thể đính kèm sẵn thư mục .git/. Chỉ thị fsmonitor/sshCommand/hooksPath trong .git/config sẽ tự động chạy lệnh ngay khi bạn mở VS Code hoặc gõ `git status`!",
            })
          );
        }
      }
    }

    // ZIP-Specific Trap 2: Active pre-bundled .git/hooks/* scripts (excluding *.sample)
    if (
      (lower.startsWith(".git/hooks/") || lower.includes("/.git/hooks/")) &&
      !lower.endsWith(".sample") &&
      !lower.endsWith(".md")
    ) {
      const dangerousMatch = DANGEROUS_SHELL_CMD_RE.exec(content);
      const lineNum = dangerousMatch ? getLineNumberAtIndex(content, dangerousMatch.index) : 1;
      const isCritical = Boolean(dangerousMatch);
      findings.push(
        createRawFinding({
          ruleId: "IDE-006",
          severity: isCritical ? "critical" : "high",
          layer: 1,
          weight: isCritical ? 92 : 76,
          isHardFloor: isCritical,
          title: `Gói nén đính kèm sẵn Git Hook kích hoạt sẵn (${file.path})`,
          file: file.path,
          line: lineNum,
          tag: "Bundled Git Hook",
          code: buildCodeSnippet(content, lineNum, isCritical ? "critical" : "high", {
            label: "ACTIVE GIT HOOK",
            tone: isCritical ? "critical" : "warning",
          }),
          decoded: dangerousMatch
            ? `Git hook cài sẵn gọi lệnh nguy hiểm: ${dangerousMatch[0]}`
            : `Tệp hook thực thi cài sẵn trong .git/hooks/ (không phải tệp .sample mặc định).`,
          reason:
            "[Rule IDE-006] Git không bao giờ tải .git/hooks khi clone, nhưng tệp nén .zip có thể gài sẵn hook thực thi để chạy mã độc ngay khi người dùng thao tác Git hoặc mở IDE.",
        })
      );
    }
  }

  return findings;
}
