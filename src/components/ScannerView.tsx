"use client";

import React, { useRef, useState } from "react";
import {
  AlertTriangle,
  ChevronDown,
  Code2,
  Cpu,
  FileArchive,
  FlaskConical,
  GitBranch,
  Github,
  History,
  KeyRound,
  ScanSearch,
  Settings2,
  Sparkles,
  Trash2,
  UploadCloud,
  X,
} from "lucide-react";
import {
  GEMINI_MODEL_OPTIONS,
  getActiveModelLabel,
  getSeverityMeta,
} from "@/config/defaultRulesConfig";
import type { DemoPresetKey } from "@/data/demoReports";
import type { ScanHistoryItem, ScanReport, ScanSettings } from "@/types/scan";

interface ScannerViewProps {
  repoUrl: string;
  branch: string;
  onRepoUrlChange: (val: string) => void;
  onBranchChange: (val: string) => void;
  settings: ScanSettings;
  onUpdateSettings: (partial: Partial<ScanSettings>) => void;
  onStartScan: () => void;
  onStartArchiveScan: (file: File) => void;
  onRunDemo: (key: DemoPresetKey) => void;
  history: ScanHistoryItem[];
  onOpenReport: (report: ScanReport) => void;
  onClearHistory: () => void;
}

export function ScannerView({
  repoUrl,
  branch,
  onRepoUrlChange,
  onBranchChange,
  settings,
  onUpdateSettings,
  onStartScan,
  onStartArchiveScan,
  onRunDemo,
  history,
  onOpenReport,
  onClearHistory,
}: ScannerViewProps) {
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [inputMode, setInputMode] = useState<"github" | "archive">("github");
  const [selectedArchive, setSelectedArchive] = useState<File | null>(null);
  const [archiveError, setArchiveError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const formatFileSize = (bytes: number): string => {
    if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    return `${(bytes / 1024).toFixed(1)} KB`;
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (inputMode === "archive") {
      if (selectedArchive) {
        onStartArchiveScan(selectedArchive);
      } else {
        fileInputRef.current?.click();
      }
      return;
    }
    onStartScan();
  };

  const handleArchivePick = (file: File | undefined) => {
    if (!file) return;
    const lower = file.name.toLowerCase();
    if (!lower.endsWith(".zip") && !lower.endsWith(".tar.gz") && !lower.endsWith(".tgz")) {
      setArchiveError(
        `Định dạng "${file.name}" chưa hỗ trợ. Vui lòng chọn tệp nén .zip, .tar.gz hoặc .tgz.`
      );
      setInputMode("archive");
      return;
    }
    if (file.size > 100 * 1024 * 1024) {
      setArchiveError("Tệp nén vượt quá giới hạn tải lên 100 MB.");
      setInputMode("archive");
      return;
    }
    setArchiveError(null);
    setSelectedArchive(file);
    setInputMode("archive");
  };

  return (
    <section className="fade-in space-y-8">
      {/* Hero Header */}
      <div className="text-center max-w-3xl mx-auto space-y-3 pt-2">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-blue-500/10 border border-blue-500/20 text-blue-400 text-xs font-medium">
          <Sparkles className="w-3.5 h-3.5" />
          <span>
            {settings.aiEnabled
              ? `Phân tích tĩnh trong RAM • Không thực thi code • Giải mã bằng ${getActiveModelLabel(settings)}`
              : "Phân tích tĩnh trong RAM • Không thực thi code • Chế độ Thuần Code (0 token AI)"}
          </span>
        </div>
        <h1 className="text-2xl sm:text-4xl font-extrabold text-white tracking-tight leading-tight">
          Kiểm tra mã độc GitHub &amp; Project{" "}
          <span className="font-mono text-emerald-400 bg-emerald-500/10 px-2 py-0.5 rounded-lg border border-emerald-500/20">
            .zip
          </span>{" "}
          trước khi{" "}
          <span className="font-mono text-blue-400 bg-blue-500/10 px-2 py-0.5 rounded-lg border border-blue-500/20">
            git clone
          </span>
        </h1>
        <p className="text-sm sm:text-base text-gray-400">
          Dán link GitHub hoặc kéo-thả tệp nén project (
          <code className="font-mono text-gray-300 text-xs">.zip</code>,{" "}
          <code className="font-mono text-gray-300 text-xs">.tar.gz</code>) để quét 3 lớp trong RAM:
          phát hiện bẫy <code className="font-mono text-gray-300 text-xs">.vscode/tasks.json</code>,{" "}
          <code className="font-mono text-gray-300 text-xs">.git/hooks</code>,{" "}
          <code className="font-mono text-gray-300 text-xs">.cursor/mcp.json</code>, code ẩn và
          stealer.
        </p>
      </div>

      {/* Main Scan Input Card (Supports Global Drag & Drop of .zip anywhere on the card) */}
      <form
        onSubmit={handleSubmit}
        onDragOver={(e) => {
          e.preventDefault();
          if (!isDragging) setIsDragging(true);
        }}
        onDragLeave={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
            setIsDragging(false);
          }
        }}
        onDrop={(e) => {
          e.preventDefault();
          setIsDragging(false);
          handleArchivePick(e.dataTransfer.files?.[0]);
        }}
        className={`max-w-4xl mx-auto glass-card rounded-2xl p-4 sm:p-6 shadow-2xl shadow-black/40 space-y-4 transition-all ${
          isDragging ? "ring-2 ring-blue-400 bg-blue-950/20" : ""
        }`}
      >
        {/* Hidden shared file input so both tabs can trigger instant .zip selection */}
        <input
          ref={fileInputRef}
          type="file"
          accept=".zip,.tar.gz,.tgz,application/zip,application/x-zip-compressed,application/gzip"
          onChange={(e) => {
            handleArchivePick(e.target.files?.[0]);
            e.target.value = "";
          }}
          className="hidden"
        />

        {/* Source Switcher: GitHub URL vs Local Project .ZIP */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-borderSubtle pb-3">
          <div className="inline-flex items-center p-1 bg-obsidian rounded-xl border border-borderSubtle">
            <button
              type="button"
              onClick={() => setInputMode("github")}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-all ${
                inputMode === "github"
                  ? "bg-blue-600/20 text-blue-300 border border-blue-500/40"
                  : "text-gray-400 hover:text-white border border-transparent"
              }`}
            >
              <Github className="w-3.5 h-3.5" />
              <span>Quét Link GitHub</span>
            </button>
            <button
              type="button"
              onClick={() => setInputMode("archive")}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-all ${
                inputMode === "archive"
                  ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                  : "text-gray-400 hover:text-white border border-transparent"
              }`}
            >
              <FileArchive className="w-3.5 h-3.5" />
              <span>Quét Project .ZIP / .TAR.GZ</span>
            </button>
          </div>
          <span className="text-[11px] font-mono text-gray-500 hidden sm:inline">
            {inputMode === "github"
              ? "Tải tarball trực tiếp vào RAM • Kéo-thả .zip vào thẻ này để chuyển nhanh"
              : "Giải nén ảo 100% trên RAM (0 byte ghi ổ cứng) • Tối đa 100 MB"}
          </span>
        </div>

        {inputMode === "github" ? (
          <div className="flex flex-col md:flex-row gap-3">
            {/* URL Input */}
            <div className="relative flex-1">
              <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-gray-400">
                <Github className="w-5 h-5" />
              </div>
              <input
                type="text"
                value={repoUrl}
                onChange={(e) => onRepoUrlChange(e.target.value)}
                placeholder="https://github.com/username/repository"
                className="w-full pl-11 pr-4 py-3.5 bg-obsidian border border-borderSubtle rounded-xl text-sm font-mono text-white placeholder-gray-500 focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 transition-all"
              />
            </div>

            {/* Branch Input */}
            <div className="relative md:w-32">
              <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-gray-400">
                <GitBranch className="w-4 h-4" />
              </div>
              <input
                type="text"
                value={branch}
                onChange={(e) => onBranchChange(e.target.value)}
                placeholder="auto (main)"
                title="Để trống để tự động lấy nhánh mặc định của repository"
                className="w-full pl-9 pr-3 py-3.5 bg-obsidian border border-borderSubtle rounded-xl text-sm font-mono text-gray-200 placeholder-gray-500 focus:outline-none focus:border-blue-500 transition-all"
              />
            </div>

            {/* Quick Upload .ZIP Shortcut Button */}
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              title="Chọn tệp project .zip trên máy để quét"
              className="px-3.5 py-3.5 bg-obsidian hover:bg-surfaceHover border border-borderSubtle hover:border-emerald-500/40 text-gray-200 hover:text-emerald-300 text-xs font-semibold rounded-xl flex items-center justify-center gap-1.5 transition-all whitespace-nowrap"
            >
              <FileArchive className="w-4 h-4 text-emerald-400" />
              <span>Tải .ZIP</span>
            </button>

            {/* Scan CTA */}
            <button
              type="submit"
              className="px-6 py-3.5 bg-blue-600 hover:bg-blue-500 active:scale-[0.98] text-white font-semibold rounded-xl shadow-lg shadow-blue-600/25 flex items-center justify-center gap-2 transition-all whitespace-nowrap animate-pulse-glow"
            >
              <ScanSearch className="w-5 h-5" />
              <span>Quét ngay</span>
            </button>
          </div>
        ) : (
          <div className="space-y-2.5">
            <div className="flex flex-col md:flex-row gap-3">
              <div
                onClick={() => fileInputRef.current?.click()}
                className={`flex-1 px-4 py-4 rounded-xl border-2 border-dashed cursor-pointer transition-all flex items-center gap-3.5 ${
                  isDragging
                    ? "border-emerald-400 bg-emerald-500/10"
                    : selectedArchive
                      ? "border-emerald-500/50 bg-emerald-950/15 hover:border-emerald-400"
                      : "border-borderSubtle bg-obsidian hover:border-blue-500/60"
                }`}
              >
                <div
                  className={`p-2.5 rounded-xl border shrink-0 ${
                    selectedArchive
                      ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-400"
                      : "bg-blue-500/10 border-blue-500/20 text-blue-400"
                  }`}
                >
                  {selectedArchive ? (
                    <FileArchive className="w-6 h-6" />
                  ) : (
                    <UploadCloud className="w-6 h-6" />
                  )}
                </div>

                <div className="min-w-0 flex-1">
                  {selectedArchive ? (
                    <>
                      <div className="flex items-center gap-2">
                        <p className="text-xs sm:text-sm font-mono font-semibold text-white truncate">
                          {selectedArchive.name}
                        </p>
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 shrink-0">
                          {formatFileSize(selectedArchive.size)}
                        </span>
                      </div>
                      <p className="text-[11px] text-emerald-400 mt-0.5">
                        Sẵn sàng quét đủ 3 lớp trong RAM (IDE/.git hooks, Unicode/Entropy/Triad, OSV &amp;{" "}
                        {settings.aiEnabled ? getActiveModelLabel(settings) : "Code Engine"})
                      </p>
                    </>
                  ) : (
                    <>
                      <p className="text-xs sm:text-sm font-medium text-gray-200">
                        Kéo thả project <code className="font-mono text-emerald-400">.zip</code> /{" "}
                        <code className="font-mono text-blue-400">.tar.gz</code> vào đây hoặc bấm để
                        chọn tệp từ máy
                      </p>
                      <p className="text-[11px] text-gray-500 mt-0.5">
                        Quét tương đương 100% với link GitHub mà không cần giải nén ra ổ cứng (kể cả bẫy{" "}
                        <code className="font-mono text-gray-400">.git/hooks</code> &amp;{" "}
                        <code className="font-mono text-gray-400">.git/config</code> đính kèm).
                      </p>
                    </>
                  )}
                </div>

                {selectedArchive && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedArchive(null);
                      setArchiveError(null);
                    }}
                    title="Gỡ tệp đã chọn"
                    className="p-1.5 rounded-lg text-gray-400 hover:text-white hover:bg-surfaceHover transition-colors"
                  >
                    <X className="w-4 h-4" />
                  </button>
                )}
              </div>

              <button
                type="submit"
                disabled={!selectedArchive}
                className={`px-6 py-3.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-45 disabled:cursor-not-allowed active:scale-[0.98] text-white font-semibold rounded-xl shadow-lg shadow-emerald-600/20 flex items-center justify-center gap-2 transition-all whitespace-nowrap ${
                  selectedArchive ? "animate-pulse-glow" : ""
                }`}
              >
                <ScanSearch className="w-5 h-5" />
                <span>Quét Project .ZIP</span>
              </button>
            </div>

            {archiveError && (
              <p className="text-xs text-risk-critical font-medium px-1">{archiveError}</p>
            )}
          </div>
        )}

        {/* AI On/Off Mode Toggle & Advanced Options Row */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
          <div className="inline-flex items-center p-1 bg-obsidian rounded-xl border border-borderSubtle self-start">
            <button
              type="button"
              onClick={() => onUpdateSettings({ aiEnabled: false })}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all flex items-center gap-1.5 ${
                !settings.aiEnabled
                  ? "bg-sky-500/20 text-sky-300 border border-sky-500/30"
                  : "text-gray-400 hover:text-white border border-transparent"
              }`}
            >
              <Code2 className="w-3.5 h-3.5" />
              <span>Quét Thuần Code (AI: Tắt)</span>
            </button>
            <button
              type="button"
              onClick={() => onUpdateSettings({ aiEnabled: true })}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all flex items-center gap-1.5 ${
                settings.aiEnabled
                  ? "bg-blue-600/20 text-blue-400 border border-blue-500/30"
                  : "text-gray-400 hover:text-white border border-transparent"
              }`}
            >
              <Cpu className="w-3.5 h-3.5" />
              <span>Quét Sâu 3 Lớp + Gemini AI</span>
              {settings.aiEnabled && !settings.geminiApiKey.trim() && (
                <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
              )}
            </button>
          </div>

          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="text-xs text-gray-400 hover:text-gray-200 flex items-center gap-1.5 self-start sm:self-auto py-1"
          >
            <Settings2 className="w-3.5 h-3.5" />
            <span>Tùy chọn nâng cao</span>
            <ChevronDown
              className={`w-3.5 h-3.5 transition-transform ${
                showAdvanced ? "rotate-180" : ""
              }`}
            />
          </button>
        </div>

        {/* Inline Gemini API Key Prompt whenever AI is ON but no API key is stored in this browser */}
        {settings.aiEnabled && !settings.geminiApiKey.trim() && (
          <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/35 space-y-2.5 fade-in">
            <div className="flex items-start gap-2.5 text-xs text-amber-200">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <p className="leading-relaxed">
                <strong>Chưa nhập Gemini API Key trên trình duyệt này:</strong> Nếu quét ngay bây giờ,
                hệ thống sẽ tự động chuyển về <strong>Chế độ Thuần Code</strong>. Hãy dán nhanh khóa{" "}
                <code className="font-mono text-amber-100">AIzaSy...</code> bên dưới để kích hoạt AI
                thẩm định thật sự:
              </p>
            </div>
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-amber-300/80">
                  <KeyRound className="w-3.5 h-3.5" />
                </div>
                <input
                  type="password"
                  value={settings.geminiApiKey}
                  onChange={(e) => onUpdateSettings({ geminiApiKey: e.target.value })}
                  placeholder="Dán Gemini API Key (AIzaSy...) — chỉ lưu cục bộ trong trình duyệt"
                  className="w-full pl-9 pr-3 py-2 bg-obsidian border border-amber-500/40 rounded-lg text-xs font-mono text-white placeholder-gray-500 focus:outline-none focus:border-blue-400"
                />
              </div>
              <select
                value={settings.geminiModel}
                onChange={(e) => onUpdateSettings({ geminiModel: e.target.value })}
                className="sm:w-64 px-3 py-2 bg-obsidian border border-borderSubtle rounded-lg text-xs font-mono text-gray-200 focus:outline-none focus:border-blue-500"
              >
                {GEMINI_MODEL_OPTIONS.filter((o) => o.value !== "Custom Model").map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.value}
                  </option>
                ))}
              </select>
            </div>
          </div>
        )}

        {/* Collapsible Advanced Panel */}
        {showAdvanced && (
          <div className="pt-3 border-t border-borderSubtle grid grid-cols-1 sm:grid-cols-2 gap-4 fade-in">
            <div>
              <label className="block text-xs font-medium text-gray-400 mb-1.5">
                GitHub Token (cho Repo Private / Tăng Rate Limit)
              </label>
              <input
                type="password"
                value={settings.githubToken}
                onChange={(e) => onUpdateSettings({ githubToken: e.target.value })}
                placeholder="ghp_xxxxxxxxxxxxxxxxxxxx"
                className="w-full px-3 py-2 bg-obsidian border border-borderSubtle rounded-lg text-xs font-mono text-gray-200 focus:outline-none focus:border-blue-500"
              />
            </div>
            <label className="flex items-center justify-between p-3 bg-obsidian rounded-lg border border-borderSubtle cursor-pointer">
              <div>
                <p className="text-xs font-medium text-gray-200">
                  Kiểm tra Fork Diff tự động
                </p>
                <p className="text-[11px] text-gray-400">
                  So sánh mã nguồn chèn thêm so với repo gốc
                </p>
              </div>
              <input
                type="checkbox"
                checked={settings.enableForkDiff}
                onChange={(e) => onUpdateSettings({ enableForkDiff: e.target.checked })}
                className="w-4 h-4 accent-blue-500 rounded cursor-pointer"
              />
            </label>
          </div>
        )}
      </form>

      {/* 3 Quick Demo Preset Cards */}
      <div className="max-w-4xl mx-auto space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-gray-400 flex items-center gap-2">
            <FlaskConical className="w-4 h-4 text-blue-400" />
            <span>Demo nhanh theo các thang độ nguy hiểm</span>
          </h2>
          <span className="text-xs text-gray-500 hidden sm:inline">
            Bấm vào thẻ để chạy thử luồng quét 3 lớp ({settings.aiEnabled ? "Bật AI" : "Tắt AI"})
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <button
            type="button"
            onClick={() => onRunDemo("critical")}
            className="text-left group glass-card hover:bg-surfaceHover rounded-xl p-4 border-l-4 border-l-risk-critical transition-all hover:-translate-y-0.5"
          >
            <div className="flex items-center justify-between mb-2">
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-bold bg-risk-critical/15 text-risk-critical border border-risk-critical/30">
                CẤP 4 • CRITICAL
              </span>
              <span className="text-xs font-mono text-risk-critical font-semibold">
                94/100
              </span>
            </div>
            <p className="font-mono text-sm font-semibold text-white group-hover:text-blue-400 transition-colors truncate">
              dev-tools-x/auto-env-sync
            </p>
            <p className="text-xs text-gray-400 mt-1.5 line-clamp-2">
              Chứa <code className="font-mono text-gray-300">.vscode/tasks.json</code> tự
              chạy &amp; payload Base64 gửi{" "}
              <code className="font-mono text-gray-300">~/.ssh</code> lên Discord Webhook.
            </p>
          </button>

          <button
            type="button"
            onClick={() => onRunDemo("high")}
            className="text-left group glass-card hover:bg-surfaceHover rounded-xl p-4 border-l-4 border-l-risk-high transition-all hover:-translate-y-0.5"
          >
            <div className="flex items-center justify-between mb-2">
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-bold bg-risk-high/15 text-risk-high border border-risk-high/30">
                CẤP 3 • HIGH
              </span>
              <span className="text-xs font-mono text-risk-high font-semibold">
                76/100
              </span>
            </div>
            <p className="font-mono text-sm font-semibold text-white group-hover:text-blue-400 transition-colors truncate">
              fast-utils/img-compress-fork
            </p>
            <p className="text-xs text-gray-400 mt-1.5 line-clamp-2">
              Repo fork chèn file JS bị làm rối (entropy cao) và dependency giả mạo
              (typosquatting).
            </p>
          </button>

          <button
            type="button"
            onClick={() => onRunDemo("clean")}
            className="text-left group glass-card hover:bg-surfaceHover rounded-xl p-4 border-l-4 border-l-risk-low transition-all hover:-translate-y-0.5"
          >
            <div className="flex items-center justify-between mb-2">
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-bold bg-risk-low/15 text-risk-low border border-risk-low/30">
                CẤP 1 • CLEAN
              </span>
              <span className="text-xs font-mono text-risk-low font-semibold">8/100</span>
            </div>
            <p className="font-mono text-sm font-semibold text-white group-hover:text-blue-400 transition-colors truncate">
              vercel-labs/clean-cli-starter
            </p>
            <p className="text-xs text-gray-400 mt-1.5 line-clamp-2">
              Mã nguồn minh bạch, không có auto-run hook độc hại, thư viện sạch trên
              OSV.dev.
            </p>
          </button>
        </div>
      </div>

      {/* Recent Scans History Table */}
      <div className="max-w-4xl mx-auto glass-card rounded-2xl overflow-hidden">
        <div className="px-5 py-4 border-b border-borderSubtle flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <History className="w-4 h-4 text-gray-400" />
            <span>Lịch sử quét gần đây</span>
          </h2>
          <div className="flex items-center gap-3">
            <span className="text-xs text-gray-500 hidden sm:inline">
              Bấm vào dòng để mở lại báo cáo
            </span>
            {history.length > 0 && (
              <button
                type="button"
                onClick={onClearHistory}
                className="text-xs text-gray-500 hover:text-gray-300 flex items-center gap-1 transition-colors"
                title="Đặt lại lịch sử mẫu"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Đặt lại</span>
              </button>
            )}
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-borderSubtle text-[11px] uppercase tracking-wider text-gray-400 bg-obsidian/50">
                <th className="py-3 px-5 font-medium">Repository</th>
                <th className="py-3 px-4 font-medium">Mức độ</th>
                <th className="py-3 px-4 font-medium">Điểm rủi ro</th>
                <th className="py-3 px-4 font-medium hidden sm:table-cell">
                  Phát hiện chính
                </th>
                <th className="py-3 px-5 font-medium text-right">Thời gian</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle text-sm">
              {history.map((item) => {
                const meta = getSeverityMeta(item.level);
                return (
                  <tr
                    key={item.id}
                    onClick={() => onOpenReport(item.report)}
                    className="hover:bg-surfaceHover cursor-pointer transition-colors"
                  >
                    <td className="py-3.5 px-5 font-mono text-xs sm:text-sm text-white font-medium">
                      {item.repo}
                    </td>
                    <td className="py-3.5 px-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[11px] font-bold border ${meta.bgSoftClass} ${meta.textClass} ${meta.borderClass}`}
                      >
                        {meta.tierLabel}
                      </span>
                    </td>
                    <td className={`py-3.5 px-4 font-mono font-semibold ${meta.textClass}`}>
                      {item.score}/100
                    </td>
                    <td className="py-3.5 px-4 text-xs text-gray-400 hidden sm:table-cell">
                      {item.summary}
                    </td>
                    <td className="py-3.5 px-5 text-right text-xs text-gray-500">
                      {item.scannedAt}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
