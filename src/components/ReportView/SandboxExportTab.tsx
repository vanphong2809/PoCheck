"use client";

import React, { useMemo, useRef, useState } from "react";
import { Box, Check, Copy, Download, Eye, EyeOff, FileCode, FileJson, FileText } from "lucide-react";
import type { ScanReport } from "@/types/scan";

interface SandboxExportTabProps {
  report: ScanReport;
  onNotify: (msg: string, tone?: "success" | "info") => void;
}

type RuntimePreset = "auto" | "node" | "python" | "rust" | "go" | "alpine";

function detectRuntimeFromReport(report: ScanReport): Exclude<RuntimePreset, "auto"> {
  const lang = (report.primaryLanguage || "").toLowerCase();
  const names = report.tree.map((t) => t.name.toLowerCase());

  if (lang.includes("typescript") || lang.includes("javascript") || names.includes("package.json")) {
    return "node";
  }
  if (
    lang.includes("python") ||
    names.includes("requirements.txt") ||
    names.includes("pyproject.toml") ||
    names.includes("setup.py")
  ) {
    return "python";
  }
  if (lang.includes("rust") || names.includes("cargo.toml")) {
    return "rust";
  }
  if (lang.includes("go") || names.includes("go.mod")) {
    return "go";
  }
  return "alpine";
}

function buildSandboxScript(report: ScanReport, preset: RuntimePreset): string {
  if (preset === "auto" && report.dockerCommand) {
    return report.dockerCommand;
  }

  const effective = preset === "auto" ? detectRuntimeFromReport(report) : preset;
  const runtimeConfig: Record<
    Exclude<RuntimePreset, "auto">,
    { image: string; shell: string; tip: string }
  > = {
    node: {
      image: "node:22-alpine",
      shell: "/bin/sh",
      tip: "# Nếu cài đặt trong sandbox: dùng `npm install --ignore-scripts` để vô hiệu hóa postinstall",
    },
    python: {
      image: "python:3.12-slim",
      shell: "/bin/bash",
      tip: "# Kiểm tra kỹ setup.py và *.pth trước khi chạy bất kỳ lệnh pip/python nào",
    },
    rust: {
      image: "rust:1-alpine",
      shell: "/bin/sh",
      tip: "# Soi kỹ build.rs trước khi chạy cargo check/build",
    },
    go: {
      image: "golang:1.23-alpine",
      shell: "/bin/sh",
      tip: "# Không chạy `go generate` trên mã nguồn chưa được xác minh",
    },
    alpine: {
      image: "alpine:3.20",
      shell: "/bin/sh",
      tip: "# Môi trường đọc mã nguồn cô lập hoàn toàn không có quyền mạng",
    },
  };

  const cfg = runtimeConfig[effective];
  const isLocal = report.repoUrl.startsWith("local://");
  const prepStep = isLocal
    ? `# 1. Giải nén tệp nén cục bộ vào thư mục tạm và gỡ bỏ toàn bộ bẫy IDE tự chạy\nTMP_DIR=$(mktemp -d) && unzip -q "./${report.repoUrl.replace("local://", "")}" -d "$TMP_DIR"`
    : `# 1. Tải bản archive không qua git clone và gỡ sạch bẫy IDE trước khi mở\nTMP_DIR=$(mktemp -d) && curl -sSL "${report.repoUrl}/archive/${report.branch}.tar.gz" | tar -xz -C "$TMP_DIR" --strip-components=1`;

  return [
    prepStep,
    `rm -rf "$TMP_DIR/.vscode" "$TMP_DIR/.cursor" "$TMP_DIR/.git/hooks" "$TMP_DIR/.envrc"`,
    ``,
    `# 2. Chạy trong Docker Sandbox cô lập tuyệt đối (No Network, Read-Only, Drop All Caps)`,
    `docker run --rm -it \\`,
    `  --network none \\`,
    `  --read-only \\`,
    `  --tmpfs /tmp:rw,noexec,nosuid \\`,
    `  --cap-drop=ALL \\`,
    `  --security-opt=no-new-privileges:true \\`,
    `  --memory=512m --cpus=1.0 --pids-limit=128 \\`,
    `  -v "$TMP_DIR:/workspace:ro" -w /workspace \\`,
    `  ${cfg.image} ${cfg.shell}`,
    cfg.tip,
  ].join("\n");
}

export function buildFullMarkdownReport(report: ScanReport): string {
  const modeText =
    report.adjudicatorMode === "gemini-ai"
      ? `Gemini AI (${report.aiSummary.modelLabel})`
      : report.telemetry?.usedAiFallback
        ? `Deterministic Code Engine (AI Fallback — ${report.telemetry.aiFallbackReason ?? "chưa kết nối Gemini"})`
        : "Deterministic Code Engine (AI: Tắt)";

  const lines: string[] = [
    `# Báo cáo Kiểm toán Bảo mật PoCheck: \`${report.repo}\``,
    ``,
    `| Thuộc tính | Giá trị |`,
    `| :--- | :--- |`,
    `| **Mức độ nguy hiểm** | **${report.levelLabel}** (${report.score}/100) |`,
    `| **Khuyến nghị** | **${report.actionTitle}** |`,
    `| **Nhánh / Commit** | \`${report.branch}\` @ \`${report.commit}\` |`,
    `| **Chế độ thẩm định Lớp 3** | ${modeText} |`,
    `| **Độ tin cậy / Metadata** | ${report.kpis.trust} |`,
    `| **Thư viện (OSV.dev)** | ${report.kpis.deps} |`,
    `| **Phạm vi quét** | ${report.kpis.files} |`,
    ...(report.telemetry
      ? [
          `| **Số liệu thực thi (Telemetry)** | Đã đọc ${report.telemetry.totalLinesScanned.toLocaleString("en-US")} dòng (${report.telemetry.scannedCodeFiles} code/script, ${report.telemetry.scannedConfigAndDocFiles} config/doc, ${report.telemetry.binaryFiles} binary) • OSV: ${report.telemetry.osvPackagesQueried} gói • Thời gian: ${report.telemetry.totalMs} ms |`,
        ]
      : []),
    ``,
    `## Đối chiếu Mục đích (README vs. Reality)`,
    `- **Mục đích công bố:** ${report.aiSummary.claimed}`,
    `- **Hành vi thực tế:** ${report.aiSummary.actual}`,
    `- **Kết luận đối chiếu:** ${
      report.aiSummary.purposeMismatch
        ? "⚠️ PHÁT HIỆN MÂU THUẪN NGHIÊM TRỌNG"
        : "✅ Khớp mô tả dự án"
    } (${report.aiSummary.confidence})`,
    ``,
  ];

  if (report.findings.length > 0) {
    lines.push(`## Chi tiết Phát hiện (${report.findings.length})`);
    for (const f of report.findings.slice(0, 15)) {
      lines.push(
        `### [${f.severity.toUpperCase()} • ${f.ruleId}] ${f.title}`,
        `- **Vị trí:** \`${f.file}:${f.line}\` (Lớp ${f.layer} • ${f.tag})`,
        `- **Giải mã / Bằng chứng:** \`${f.aiDecode.decoded.replace(/`/g, "'")}\``,
        `- **Phân tích:** ${f.aiDecode.reason}`,
        ``
      );
    }
  } else {
    lines.push(`## Chi tiết Phát hiện`, `Không phát hiện hành vi độc hại hoặc bẫy tự chạy nào.`, ``);
  }

  return lines.join("\n");
}

/**
 * Synchronous fallback copy via hidden <textarea> + document.execCommand("copy").
 * Works on Windows Chrome / Edge / Firefox even over HTTP / LAN IP (where navigator.clipboard is undefined).
 */
function legacyExecCommandCopy(text: string): boolean {
  if (typeof document === "undefined") return false;
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.top = "0";
  textarea.style.left = "-9999px";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);

  const prevFocus = document.activeElement as HTMLElement | null;
  textarea.focus({ preventScroll: true });
  textarea.select();
  textarea.setSelectionRange(0, text.length);

  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }

  document.body.removeChild(textarea);
  prevFocus?.focus?.({ preventScroll: true });
  return ok;
}

export function SandboxExportTab({ report, onNotify }: SandboxExportTabProps) {
  const [runtimePreset, setRuntimePreset] = useState<RuntimePreset>("auto");
  const [showMarkdownPreview, setShowMarkdownPreview] = useState(false);
  const [copiedKey, setCopiedKey] = useState<"docker" | "md" | null>(null);
  const mdPreviewRef = useRef<HTMLTextAreaElement | null>(null);

  const detectedRuntime = useMemo(() => detectRuntimeFromReport(report), [report]);
  const dockerCmd = useMemo(
    () => buildSandboxScript(report, runtimePreset),
    [report, runtimePreset]
  );
  const markdownText = useMemo(() => buildFullMarkdownReport(report), [report]);

  const markCopied = (key: "docker" | "md") => {
    setCopiedKey(key);
    setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 2000);
  };

  const copyToClipboard = async (
    text: string,
    msg: string,
    key: "docker" | "md"
  ) => {
    const canUseAsyncClipboard =
      typeof window !== "undefined" &&
      window.isSecureContext &&
      typeof navigator !== "undefined" &&
      Boolean(navigator.clipboard?.writeText);

    // 1. On HTTP / LAN IP on Windows (non-secure context), invoke execCommand synchronously on the click gesture
    if (!canUseAsyncClipboard) {
      if (legacyExecCommandCopy(text)) {
        markCopied(key);
        onNotify(msg, "success");
        return;
      }
    } else {
      try {
        await navigator.clipboard.writeText(text);
        markCopied(key);
        onNotify(msg, "success");
        return;
      } catch {
        if (legacyExecCommandCopy(text)) {
          markCopied(key);
          onNotify(msg, "success");
          return;
        }
      }
    }

    // 2. Ultimate fallback: reveal & pre-select Markdown box so Ctrl+C copies immediately
    if (key === "md") {
      setShowMarkdownPreview(true);
      setTimeout(() => {
        mdPreviewRef.current?.focus();
        mdPreviewRef.current?.select();
      }, 40);
    }
    onNotify("Trình duyệt chặn clipboard tự động — đã bôi đen sẵn, bạn chỉ cần bấm Ctrl+C!", "info");
  };

  const triggerDownload = (content: string, mime: string, filename: string, msg: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.style.display = "none";
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    }, 200);
    onNotify(msg, "success");
  };

  const safeSlug = report.repo.replace(/[^a-zA-Z0-9-_]/g, "_");

  const handleCopyMarkdown = () => {
    void copyToClipboard(markdownText, "Đã sao chép báo cáo chi tiết dạng Markdown!", "md");
  };

  const handleDownloadMarkdown = () => {
    triggerDownload(
      markdownText,
      "text/markdown;charset=utf-8",
      `pocheck-${safeSlug}-audit.md`,
      "Đã tải xuống tệp báo cáo Markdown (.md)!"
    );
  };

  const handleDownloadJson = () => {
    triggerDownload(
      JSON.stringify(report, null, 2),
      "application/json;charset=utf-8",
      `pocheck-${safeSlug}-report.json`,
      "Đã tải xuống tệp báo cáo JSON đầy đủ!"
    );
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
      {/* Docker Sandbox Card */}
      <div className="glass-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Box className="w-4 h-4 text-blue-400" />
              <span>Chạy thử trong Docker Sandbox cô lập</span>
            </h3>
            <p className="text-xs text-gray-400 mt-1">
              Tự nhận diện môi trường (<span className="font-mono text-gray-300">{detectedRuntime}</span>),
              ngắt mạng (<code className="font-mono text-gray-300">--network none</code>), khóa đọc-ghi và gỡ
              bỏ bẫy <code className="font-mono text-gray-300">.vscode/.cursor</code>.
            </p>
          </div>

          <select
            value={runtimePreset}
            onChange={(e) => setRuntimePreset(e.target.value as RuntimePreset)}
            className="bg-obsidian border border-borderSubtle rounded-lg px-2.5 py-1.5 text-xs font-mono text-gray-200 focus:outline-none focus:border-blue-500"
          >
            <option value="auto">Tự động ({detectedRuntime})</option>
            <option value="node">Node.js 22 Alpine</option>
            <option value="python">Python 3.12 Slim</option>
            <option value="rust">Rust 1 Alpine</option>
            <option value="go">Go 1.23 Alpine</option>
            <option value="alpine">Alpine Minimal</option>
          </select>
        </div>

        <pre className="p-4 rounded-xl bg-terminalBg border border-borderSubtle font-mono text-xs text-emerald-400 overflow-x-auto leading-relaxed">
          {dockerCmd}
        </pre>

        <button
          type="button"
          onClick={() => void copyToClipboard(dockerCmd, "Đã sao chép lệnh Docker Sandbox!", "docker")}
          className="w-full sm:w-auto px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold flex items-center justify-center gap-2 transition-all"
        >
          {copiedKey === "docker" ? (
            <>
              <Check className="w-3.5 h-3.5 text-emerald-300" />
              <span>Đã sao chép lệnh Docker!</span>
            </>
          ) : (
            <>
              <Copy className="w-3.5 h-3.5" />
              <span>Sao chép lệnh Docker Sandbox</span>
            </>
          )}
        </button>
      </div>

      {/* Export Report Card */}
      <div className="glass-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Download className="w-4 h-4 text-indigo-400" />
              <span>Xuất &amp; Chia sẻ báo cáo Audit</span>
            </h3>
            <p className="text-xs text-gray-400 mt-1">
              Lưu trữ bằng chứng kiểm tra bảo mật đầy đủ (gồm bảng đối chiếu README, danh sách IOC
              giải mã) để dán vào GitHub Issue / Slack hoặc đưa vào CI/CD.
            </p>
          </div>

          <button
            type="button"
            onClick={() => setShowMarkdownPreview((v) => !v)}
            className="px-2.5 py-1.5 rounded-lg bg-obsidian hover:bg-surfaceHover border border-borderSubtle text-xs text-gray-300 hover:text-white flex items-center gap-1.5 transition-colors"
          >
            {showMarkdownPreview ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
            <span>{showMarkdownPreview ? "Ẩn Markdown" : "Xem Markdown"}</span>
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
          <button
            type="button"
            onClick={handleCopyMarkdown}
            className="p-4 rounded-xl bg-obsidian hover:bg-surfaceHover border border-borderSubtle text-left transition-all group"
          >
            <div className="flex items-center justify-between mb-2">
              <FileText className="w-5 h-5 text-blue-400" />
              {copiedKey === "md" ? (
                <Check className="w-4 h-4 text-emerald-400" />
              ) : (
                <Copy className="w-4 h-4 text-gray-500 group-hover:text-white" />
              )}
            </div>
            <p className="text-sm font-semibold text-white">
              {copiedKey === "md" ? "Đã sao chép!" : "Copy Markdown"}
            </p>
            <p className="text-xs text-gray-400 mt-0.5">
              Dán nhanh 1 chạm vào Slack / GitHub PR
            </p>
          </button>

          <button
            type="button"
            onClick={handleDownloadMarkdown}
            className="p-4 rounded-xl bg-obsidian hover:bg-surfaceHover border border-borderSubtle text-left transition-all group"
          >
            <div className="flex items-center justify-between mb-2">
              <FileCode className="w-5 h-5 text-indigo-400" />
              <Download className="w-4 h-4 text-gray-500 group-hover:text-white" />
            </div>
            <p className="text-sm font-semibold text-white">Tải file .MD</p>
            <p className="text-xs text-gray-400 mt-0.5">
              Lưu biên bản kiểm toán Markdown
            </p>
          </button>

          <button
            type="button"
            onClick={handleDownloadJson}
            className="p-4 rounded-xl bg-obsidian hover:bg-surfaceHover border border-borderSubtle text-left transition-all group"
          >
            <div className="flex items-center justify-between mb-2">
              <FileJson className="w-5 h-5 text-emerald-400" />
              <Download className="w-4 h-4 text-gray-500 group-hover:text-white" />
            </div>
            <p className="text-sm font-semibold text-white">Tải file JSON</p>
            <p className="text-xs text-gray-400 mt-0.5">
              Dữ liệu máy đọc đầy đủ cho CI/CD
            </p>
          </button>
        </div>

        {showMarkdownPreview && (
          <div className="space-y-1.5 pt-1 fade-in">
            <div className="flex items-center justify-between text-[11px] text-gray-400">
              <span>Nội dung Markdown (có thể bấm vào ô để Ctrl+A / Ctrl+C):</span>
              <button
                type="button"
                onClick={() => {
                  mdPreviewRef.current?.focus();
                  mdPreviewRef.current?.select();
                }}
                className="text-blue-400 hover:text-blue-300 font-medium"
              >
                Bôi đen tất cả
              </button>
            </div>
            <textarea
              ref={mdPreviewRef}
              readOnly
              value={markdownText}
              rows={9}
              onClick={(e) => (e.currentTarget as HTMLTextAreaElement).select()}
              className="w-full p-3 rounded-xl bg-terminalBg border border-borderSubtle font-mono text-xs text-gray-200 focus:outline-none focus:border-blue-500 leading-relaxed"
            />
          </div>
        )}
      </div>
    </div>
  );
}
