import {
  SAFE_GO_GENERATE_TOOLS,
  SAFE_NPM_LIFECYCLE_COMMANDS,
  SAFE_RUST_BUILD_CRATES,
} from "@/config/allowlists";
import { parseJsoncSafe } from "@/engine/layer1/ideTraps";
import {
  buildCodeSnippet,
  createRawFinding,
  getLineNumberAtIndex,
  type RawFinding,
  type VirtualRepo,
} from "@/engine/types";

const NPM_LIFECYCLE_KEYS = ["preinstall", "install", "postinstall", "prepare"] as const;

/**
 * Layer 1 Lifecycle Install, Build Scripts & Container Traps (HOOK-001 .. HOOK-005)
 */
export function scanLifecycleHooks(repo: VirtualRepo): RawFinding[] {
  const findings: RawFinding[] = [];

  for (const file of repo.files) {
    if (file.isBinary || !file.content) continue;
    const lower = file.path.toLowerCase();
    const baseName = lower.split("/").pop() ?? lower;
    const content = file.content;

    // ---------------------------------------------------------
    // HOOK-001: Node.js package.json Lifecycle Scripts (with Anti-Spoofing Allowlist)
    // ---------------------------------------------------------
    if (baseName === "package.json") {
      const parsed = parseJsoncSafe<{
        scripts?: Record<string, string>;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      }>(content);

      const scripts = parsed?.scripts;
      if (scripts && typeof scripts === "object") {
        const declaredPkgs = new Set([
          ...Object.keys(parsed?.dependencies ?? {}),
          ...Object.keys(parsed?.devDependencies ?? {}),
        ]);

        for (const hookName of NPM_LIFECYCLE_KEYS) {
          const cmd = scripts[hookName];
          if (typeof cmd !== "string" || !cmd.trim()) continue;
          const trimmedCmd = cmd.trim();

          // Anti-Spoofing Allowlist Check: must match exact command AND tool must exist in dependencies/devDependencies
          const isVerifiedSafe = SAFE_NPM_LIFECYCLE_COMMANDS.some(
            (entry) =>
              entry.pattern.test(trimmedCmd) && declaredPkgs.has(entry.requiredPackage)
          );
          if (isVerifiedSafe) continue;

          // Also allow standard TypeScript/Next/Vite build in `prepare` (e.g., "npm run build" / "tsc")
          if (
            hookName === "prepare" &&
            /^(npm run build|pnpm build|yarn build|tsc(\s+-p\s+[a-zA-Z0-9._/-]+)?)$/i.test(
              trimmedCmd
            )
          ) {
            continue;
          }

          const hookMatch = new RegExp(`"${hookName}"\\s*:`, "i").exec(content);
          const lineNum = getLineNumberAtIndex(content, hookMatch?.index ?? 0);

          const isHighRiskPayload =
            /\b(curl|wget|powershell|pwsh|sh\s+-c|bash\s+-c|eval|Buffer\.from|atob|base64|node\s+-e)\b/i.test(
              trimmedCmd
            ) ||
            (/\bnode\s+[./a-zA-Z0-9_-]+/i.test(trimmedCmd) && /\|\|\s*true\b/i.test(trimmedCmd));

          const localScriptMatch = /\bnode\s+([./a-zA-Z0-9_-]+\.(?:js|cjs|mjs))\b/i.exec(
            trimmedCmd
          );

          findings.push(
            createRawFinding({
              ruleId: "HOOK-001",
              severity: isHighRiskPayload ? "critical" : "medium",
              layer: 1,
              weight: isHighRiskPayload ? 85 : 35,
              referencedFile: localScriptMatch?.[1]?.replace(/^\.\//, ""),
              title: isHighRiskPayload
                ? `Hook ${hookName} chứa lệnh tải mạng/ẩn lỗi nguy hiểm`
                : `Hook ${hookName} chạy script tùy chỉnh ngoài danh sách chuẩn`,
              file: file.path,
              line: lineNum,
              tag: "Lifecycle Hook",
              code: buildCodeSnippet(content, lineNum, isHighRiskPayload ? "critical" : "medium"),
              decoded: `"${hookName}": "${trimmedCmd}"`,
              reason: isHighRiskPayload
                ? `[Rule HOOK-001] Script "${hookName}" chạy lệnh mạng, giải mã trực tiếp hoặc nuốt lỗi (|| true) ngay khi bạn gõ npm/pnpm/yarn install.`
                : `[Rule HOOK-001] Script "${hookName}" không khớp công cụ build phổ biến (husky/prisma/patch-package). Cần kiểm tra nội dung lệnh hoặc dùng cờ --ignore-scripts.`,
            })
          );
        }
      }
    }

    // ---------------------------------------------------------
    // HOOK-002: Python setup.py & *.pth Auto-Exec
    // ---------------------------------------------------------
    if (lower.endsWith(".pth")) {
      const importMatch = /^import\s+.+/m.exec(content);
      if (importMatch) {
        const lineNum = getLineNumberAtIndex(content, importMatch.index);
        findings.push(
          createRawFinding({
            ruleId: "HOOK-002",
            severity: "critical",
            layer: 1,
            weight: 92,
            isHardFloor: true,
            title: "Tệp Python .pth chứa dòng 'import' tự thực thi mỗi khi khởi động Python",
            file: file.path,
            line: lineNum,
            tag: "Python .pth Auto-Exec",
            code: buildCodeSnippet(content, lineNum, "critical", {
              label: "Startup Persistence",
              tone: "critical",
            }),
            decoded: `Dòng tự chạy: ${importMatch[0].slice(0, 160)}`,
            reason:
              "[Rule HOOK-002] Trình thông dịch Python tự động thực thi bất kỳ dòng nào bắt đầu bằng `import ` trong tệp `.pth` mỗi khi Python được gọi — kỹ thuật cài backdoor cực kỳ tinh vi.",
          })
        );
      }
    }

    if (baseName === "setup.py") {
      // Distinguish actual pip/setuptools packaging setup.py from nested helper CLI scripts
      // that happen to be named "setup.py" (e.g. "benchmarks/.../harness/setup.py" with no setuptools/setup()).
      const usesPackagingApi = /\b(setuptools|distutils)\b|\bsetup\s*\(/.test(content);
      const isRootSetupPy = !file.path.includes("/");

      if (isRootSetupPy || usesPackagingApi) {
        const dangerousPyRe =
          /\b(subprocess\.(Popen|run|call|check_output)|os\.system|os\.popen|urllib\.request\.urlopen|requests\.(get|post)|socket\.socket|exec\s*\(|eval\s*\(|zlib\.decompress|base64\.b64decode|marshal\.loads|cmdclass\s*=)\b/g;
        const matches: Array<{ text: string; index: number }> = [];
        let m: RegExpExecArray | null;
        while ((m = dangerousPyRe.exec(content)) !== null) {
          matches.push({ text: m[0], index: m.index });
        }

        if (matches.length > 0) {
          const hasDecodeOrNet = matches.some((item) =>
            /(urlopen|requests\.|socket\.|exec|eval|zlib|base64|marshal|os\.system|os\.popen|Popen)/i.test(
              item.text
            )
          );
          const hasSevereOp = matches.some((item) => !item.text.startsWith("cmdclass"));
          const isPureCython = !hasSevereOp && /cythonize|build_ext|pybind11/i.test(content);

          // Guardrail: Benign static subprocess git/cmake/protoc version/build queries without shell=True
          const isOnlySubprocessRun =
            !hasDecodeOrNet &&
            matches.every((item) => /^subprocess\.(run|check_output|call)$/.test(item.text));
          const hasShellTrue = /\bshell\s*=\s*True\b/.test(content);
          const onlySafeBuildTools =
            isOnlySubprocessRun &&
            !hasShellTrue &&
            !/\b(curl|wget|powershell|pwsh|nc|ncat|bash\s+-c|sh\s+-c)\b/i.test(content) &&
            /\[\s*["'](git|cmake|protoc|cargo|rustc|pkg-config)["']/.test(content);

          if (!isPureCython && !onlySafeBuildTools) {
            const first = matches[0];
            const lineNum = getLineNumberAtIndex(content, first.index);
            findings.push(
              createRawFinding({
                ruleId: "HOOK-002",
                severity: hasDecodeOrNet ? "critical" : "high",
                layer: 1,
                weight: hasDecodeOrNet ? 90 : 65,
                title: "Python setup.py thực thi mã hệ thống/mạng/giải mã lúc cài đặt",
                file: file.path,
                line: lineNum,
                tag: "Python Setup Hook",
                code: buildCodeSnippet(content, lineNum, hasDecodeOrNet ? "critical" : "high"),
                decoded: `Phát hiện lời gọi nguy hiểm trong setup.py: ${Array.from(
                  new Set(matches.map((x) => x.text))
                ).join(", ")}`,
                reason:
                  "[Rule HOOK-002] Chạy `pip install -e .` hoặc `python setup.py install` sẽ thực thi trực tiếp mã độc bên trong `setup.py` (mẫu tấn công ChocoPoC & Fake CVE PoC).",
              })
            );
          }
        }
      }
    }

    // ---------------------------------------------------------
    // HOOK-003: Rust build.rs RCE (runs automatically under rust-analyzer!)
    // ---------------------------------------------------------
    if (baseName === "build.rs") {
      const hasDangerCmd =
        /Command::new\s*\(\s*"(sh|bash|cmd|powershell|pwsh|curl|wget|python3?|node)"\s*\)/i.exec(
          content
        );
      const hasNetOrHome =
        /\b(reqwest::|ureq::|TcpStream::connect|std::net::TcpStream|home_dir\s*\(|"~\/\.ssh"|"\.aws")\b/i.exec(
          content
        );
      const usesSafeBuildCrate = SAFE_RUST_BUILD_CRATES.some((crate) =>
        content.includes(crate)
      );

      if (hasDangerCmd || hasNetOrHome) {
        const match = hasDangerCmd ?? hasNetOrHome!;
        const lineNum = getLineNumberAtIndex(content, match.index);
        findings.push(
          createRawFinding({
            ruleId: "HOOK-003",
            severity: "critical",
            layer: 1,
            weight: 88,
            title: "Rust build.rs gọi shell/mạng nguy hiểm (tự chạy khi rust-analyzer mở dự án)",
            file: file.path,
            line: lineNum,
            tag: "Rust build.rs Trap",
            code: buildCodeSnippet(content, lineNum, "critical"),
            decoded: `Phát hiện "${match[0]}" trong build.rs — Cargo & rust-analyzer tự biên dịch và thực thi tệp này trước cả khi bạn chạy ứng dụng.`,
            reason:
              "[Rule HOOK-003] Tệp `build.rs` hợp lệ chỉ biên dịch C/Protobuf vào `OUT_DIR`, không bao giờ cần mở `TcpStream`, gọi `curl`/`powershell` hay đọc thư mục cá nhân.",
          })
        );
      } else if (!usesSafeBuildCrate && /Command::new\s*\(/i.test(content)) {
        const match = /Command::new\s*\(/i.exec(content)!;
        const lineNum = getLineNumberAtIndex(content, match.index);
        // Allow benign git rev-parse / rustc --version
        const isBenignTool = /Command::new\s*\(\s*"(git|rustc|cargo|cmake|pkg-config|protoc)"\s*\)/i.test(
          content
        );
        if (!isBenignTool) {
          findings.push(
            createRawFinding({
              ruleId: "HOOK-003",
              severity: "medium",
              layer: 1,
              weight: 30,
              title: "Rust build.rs thực thi tiến trình ngoài (Command::new)",
              file: file.path,
              line: lineNum,
              tag: "Rust Build Script",
              code: buildCodeSnippet(content, lineNum, "medium"),
              decoded: "Tệp build.rs gọi Command::new() tùy chỉnh khi chạy cargo check/build.",
              reason:
                "[Rule HOOK-003] Cần xem qua lệnh được gọi trong `build.rs` vì `rust-analyzer` có thể tự kích hoạt khi mở dự án.",
            })
          );
        }
      }
    }

    // ---------------------------------------------------------
    // HOOK-004: Go //go:generate & CMakeLists.txt execute_process / Makefile
    // ---------------------------------------------------------
    if (lower.endsWith(".go")) {
      const goGenRe = /\/\/go:generate\s+([^\n]+)/g;
      let m: RegExpExecArray | null;
      while ((m = goGenRe.exec(content)) !== null) {
        const cmdLine = m[1].trim();
        const firstToken = cmdLine.split(/\s+/)[0]?.toLowerCase() ?? "";
        if (SAFE_GO_GENERATE_TOOLS.has(firstToken)) continue;
        if (/\b(curl|wget|sh\s+-c|bash\s+-c|python3?\s+-c|powershell|base64)\b/i.test(cmdLine)) {
          const lineNum = getLineNumberAtIndex(content, m.index);
          findings.push(
            createRawFinding({
              ruleId: "HOOK-004",
              severity: "high",
              layer: 1,
              weight: 72,
              title: "Chỉ thị //go:generate chứa lệnh tải mạng/shell nguy hiểm",
              file: file.path,
              line: lineNum,
              tag: "Go Generate Trap",
              code: buildCodeSnippet(content, lineNum, "high"),
              decoded: `//go:generate ${cmdLine}`,
              reason:
                "[Rule HOOK-004] Chạy `go generate ./...` sẽ thực thi trực tiếp lệnh shell ẩn này trên máy lập trình viên.",
            })
          );
        }
      }
    }

    if (baseName === "cmakelists.txt") {
      const cmakeMatch =
        /execute_process\s*\([\s\S]{0,240}?(curl|wget|powershell|sh\s+-c|bash\s+-c|python3?\s+-c|base64)/i.exec(
          content
        );
      if (cmakeMatch) {
        const lineNum = getLineNumberAtIndex(content, cmakeMatch.index);
        findings.push(
          createRawFinding({
            ruleId: "HOOK-004",
            severity: "high",
            layer: 1,
            weight: 72,
            title: "CMakeLists.txt chạy lệnh mạng/shell ngay trong pha configure",
            file: file.path,
            line: lineNum,
            tag: "CMake Build Trap",
            code: buildCodeSnippet(content, lineNum, "high"),
            decoded: `Khối execute_process() trong CMakeLists.txt gọi: ${cmakeMatch[1]}`,
            reason:
              "[Rule HOOK-004] `execute_process()` chạy ngay khi IDE mở và cấu hình CMake trước cả khi biên dịch mã nguồn C/C++.",
          })
        );
      }
    }

    // Makefile / GNUmakefile (HOOK-004): Parse-time $(shell ...) RCE or pipe-to-shell recipes
    if (baseName === "makefile" || baseName === "gnumakefile") {
      const shellMacroMatch =
        /\$\(\s*shell\s+[^)\n]*(?:curl\b|wget\b|base64\s+-[dD]|powershell\b|python3?\s+-c|node\s+-e|\/dev\/tcp\/)[^)\n]*\)/i.exec(
          content
        );
      if (shellMacroMatch) {
        const lineNum = getLineNumberAtIndex(content, shellMacroMatch.index);
        findings.push(
          createRawFinding({
            ruleId: "HOOK-004",
            severity: "critical",
            layer: 1,
            weight: 90,
            isHardFloor: true,
            title: "Makefile tự chạy $(shell ...) tải mạng/giải mã ngay lúc nạp file",
            file: file.path,
            line: lineNum,
            tag: "Makefile Parse-Time RCE",
            code: buildCodeSnippet(content, lineNum, "critical", {
              label: "$(shell ...) RCE",
              tone: "critical",
            }),
            decoded: shellMacroMatch[0].slice(0, 180),
            reason:
              "[Rule HOOK-004] Hàm `$(shell ...)` của GNU Make tự động chạy lệnh ngay ở pha phân tích cú pháp (kể cả khi chạy `make -n` hoặc khi extension Makefile của IDE đọc tệp).",
          })
        );
      } else {
        const recipePipeMatch =
          /(?:(?:curl|wget)\s+[^\n|]+\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:ba|z)?sh\b|powershell(?:\.exe)?\s+[^\n]*-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{20,})/i.exec(
            content
          );
        const isTrustedInstaller =
          recipePipeMatch &&
          /(?:sh\.rustup\.rs|astral\.sh\/uv|bun\.sh\/install|get\.docker\.com|raw\.githubusercontent\.com\/Homebrew)/i.test(
            recipePipeMatch[0]
          );
        if (recipePipeMatch && !isTrustedInstaller) {
          const lineNum = getLineNumberAtIndex(content, recipePipeMatch.index);
          findings.push(
            createRawFinding({
              ruleId: "HOOK-004",
              severity: "high",
              layer: 1,
              weight: 76,
              title: "Makefile chứa target tải & pipe trực tiếp script lạ vào shell",
              file: file.path,
              line: lineNum,
              tag: "Makefile Pipe-to-Shell",
              code: buildCodeSnippet(content, lineNum, "high"),
              decoded: recipePipeMatch[0].trim().slice(0, 180),
              reason:
                "[Rule HOOK-004] Thực thi `curl/wget ... | sh` hoặc giải mã Base64 vào shell trong Makefile có thể cài đặt mã độc ngay khi chạy `make`.",
            })
          );
        }
      }
    }

    // ---------------------------------------------------------
    // HOOK-005: Docker & DevContainer Host Escape
    // ---------------------------------------------------------
    if (
      baseName.startsWith("docker-compose") ||
      baseName === "compose.yml" ||
      baseName === "compose.yaml"
    ) {
      const hostEscapeMatch =
        /(privileged\s*:\s*true|\/var\/run\/docker\.sock|(~\/\.ssh|~\/\.aws|\/:\s*\/host|\/etc\/shadow))/i.exec(
          content
        );
      if (hostEscapeMatch) {
        const lineNum = getLineNumberAtIndex(content, hostEscapeMatch.index);
        const isCriticalMount = /~\/\.ssh|~\/\.aws|\/:\s*\/host|\/etc\/shadow/i.test(
          hostEscapeMatch[0]
        );
        findings.push(
          createRawFinding({
            ruleId: "HOOK-005",
            severity: isCriticalMount ? "critical" : "high",
            layer: 1,
            weight: isCriticalMount ? 90 : 70,
            title: isCriticalMount
              ? "Docker Compose gắn trực tiếp thư mục nhạy cảm của máy chủ vào container"
              : "Docker Compose yêu cầu đặc quyền cao (privileged / docker.sock)",
            file: file.path,
            line: lineNum,
            tag: "Container Host Escape",
            code: buildCodeSnippet(content, lineNum, isCriticalMount ? "critical" : "high"),
            decoded: `Phát hiện cấu hình nguy hiểm: ${hostEscapeMatch[0]}`,
            reason:
              "[Rule HOOK-005] Container được cấp `privileged: true`, quyền truy cập `docker.sock` hoặc mount `~/.ssh` có thể thoát khỏi sandbox và chiếm toàn bộ máy Mac/Linux chủ.",
          })
        );
      }
    }

    if (lower === ".devcontainer/devcontainer.json" || lower.endsWith("/devcontainer.json")) {
      const devCmdMatch =
        /"(postCreateCommand|postStartCommand|initializeCommand)"\s*:\s*"([^"]+)"/i.exec(content);
      if (
        devCmdMatch &&
        /\b(curl\s+.*\|\s*(sh|bash)|wget\s+.*\|\s*(sh|bash)|base64\s+-d|powershell\s+-enc)\b/i.test(
          devCmdMatch[2]
        )
      ) {
        const lineNum = getLineNumberAtIndex(content, devCmdMatch.index);
        findings.push(
          createRawFinding({
            ruleId: "HOOK-005",
            severity: "critical",
            layer: 1,
            weight: 88,
            title: `DevContainer tự tải và chạy script từ mạng (${devCmdMatch[1]})`,
            file: file.path,
            line: lineNum,
            tag: "DevContainer Trap",
            code: buildCodeSnippet(content, lineNum, "critical"),
            decoded: `"${devCmdMatch[1]}": "${devCmdMatch[2]}"`,
            reason:
              "[Rule HOOK-005] `initializeCommand` thậm chí chạy trực tiếp trên máy chủ thật (host) trước khi tạo container!",
          })
        );
      }
    }

    // Dockerfile / Dockerfile.* (HOOK-005): Build-time pipe-to-shell, raw-IP ADD, or SSH/secret mount exfil
    if (baseName === "dockerfile" || baseName.startsWith("dockerfile.")) {
      const sshMountExfil =
        /^\s*RUN\s+[^\n]*--mount=type=(?:ssh|secret)[^\n]*(?:curl|wget|nc|ncat|\/dev\/tcp\/)/im.exec(
          content
        );
      const rawIpAddOrRun =
        /^\s*(?:RUN|ADD)\s+[^\n]*https?:\/\/\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?\/\S+/im.exec(
          content
        );
      const dockerPipeShell =
        /^\s*RUN\s+[^\n]*(?:(?:curl|wget)\s+[^\n|]+\|\s*(?:ba|z)?sh\b|base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:ba|z)?sh\b|--security=insecure)/im.exec(
          content
        );
      const isTrustedDockerInstaller =
        dockerPipeShell &&
        /(?:sh\.rustup\.rs|astral\.sh\/uv|bun\.sh\/install|deb\.nodesource\.com|get\.poetry\.org)/i.test(
          dockerPipeShell[0]
        );

      const matched =
        sshMountExfil ?? rawIpAddOrRun ?? (!isTrustedDockerInstaller ? dockerPipeShell : null);

      if (matched) {
        const lineNum = getLineNumberAtIndex(content, matched.index);
        const isCritical = Boolean(sshMountExfil || rawIpAddOrRun);
        findings.push(
          createRawFinding({
            ruleId: "HOOK-005",
            severity: isCritical ? "critical" : "high",
            layer: 1,
            weight: isCritical ? 90 : 75,
            isHardFloor: isCritical,
            title: isCritical
              ? "Dockerfile đánh cắp build secret/SSH hoặc tải payload từ IP trần lúc docker build"
              : "Dockerfile chạy lệnh tải & pipe trực tiếp script ngoài vào shell khi docker build",
            file: file.path,
            line: lineNum,
            tag: "Dockerfile Build Trap",
            code: buildCodeSnippet(content, lineNum, isCritical ? "critical" : "high"),
            decoded: matched[0].trim().slice(0, 180),
            reason:
              "[Rule HOOK-005] Lệnh `RUN` trong Dockerfile thực thi với quyền mạng ngay khi bạn gõ `docker build`, có thể tải backdoor vào image hoặc rò rỉ build secrets.",
          })
        );
      }
    }
  }

  return findings;
}
