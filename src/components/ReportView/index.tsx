"use client";

import React, { useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  Box,
  Bug,
  Code2,
  FolderTree,
  OctagonAlert,
  Package,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { getSeverityMeta } from "@/config/defaultRulesConfig";
import type { DemoPresetKey } from "@/data/demoReports";
import type { ReportTabName, ScanReport } from "@/types/scan";
import { DependenciesTab } from "./DependenciesTab";
import { FileTreeTab } from "./FileTreeTab";
import { FindingsSplitTab } from "./FindingsSplitTab";
import { SandboxExportTab } from "./SandboxExportTab";

interface ReportViewProps {
  report: ScanReport;
  onBackToScanner: () => void;
  onOpenSettings?: () => void;
  onSwitchDemoReport: (key: DemoPresetKey) => void;
  onNotify: (msg: string, tone?: "success" | "info") => void;
}

export function ReportView({
  report,
  onBackToScanner,
  onOpenSettings,
  onSwitchDemoReport,
  onNotify,
}: ReportViewProps) {
  const [activeTab, setActiveTab] = useState<ReportTabName>("findings");
  const meta = getSeverityMeta(report.level);
  const isAiMode = report.adjudicatorMode === "gemini-ai";
  const usedAiFallback = Boolean(report.telemetry?.usedAiFallback);
  const isDemoReport = report.id.startsWith("demo-");

  const tabBtnClass = (tab: ReportTabName) =>
    activeTab === tab
      ? "px-4 py-2.5 text-sm font-medium border-b-2 border-blue-500 text-blue-400 transition-all whitespace-nowrap flex items-center gap-2"
      : "px-4 py-2.5 text-sm font-medium border-b-2 border-transparent text-gray-400 hover:text-gray-200 transition-all whitespace-nowrap flex items-center gap-2";

  return (
    <section className="fade-in space-y-6">
      {/* Top Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBackToScanner}
          className="text-xs font-medium text-gray-400 hover:text-white flex items-center gap-1.5 transition-colors"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Quay lại trang quét</span>
        </button>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-gray-500 hidden sm:inline">
            Chuyển nhanh báo cáo Demo:
          </span>
          <button
            type="button"
            onClick={() => onSwitchDemoReport("critical")}
            className="px-2.5 py-1 rounded-lg text-xs font-medium bg-risk-critical/10 text-risk-critical border border-risk-critical/30 hover:bg-risk-critical/20 transition-all"
          >
            Cấp 4 (Đỏ)
          </button>
          <button
            type="button"
            onClick={() => onSwitchDemoReport("high")}
            className="px-2.5 py-1 rounded-lg text-xs font-medium bg-risk-high/10 text-risk-high border border-risk-high/30 hover:bg-risk-high/20 transition-all"
          >
            Cấp 3 (Cam)
          </button>
          <button
            type="button"
            onClick={() => onSwitchDemoReport("clean")}
            className="px-2.5 py-1 rounded-lg text-xs font-medium bg-risk-low/10 text-risk-low border border-risk-low/30 hover:bg-risk-low/20 transition-all"
          >
            Cấp 1 (Xanh)
          </button>
        </div>
      </div>

      {isDemoReport && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200 flex flex-wrap items-center justify-between gap-2">
          <span>
            <strong>BÁO CÁO MẪU MINH HỌA (DEMO):</strong> Dữ liệu của{" "}
            <code className="font-mono text-amber-100">{report.repo}</code> dùng để minh họa giao
            diện. Để kiểm tra repo thật, hãy bấm <strong>Quay lại trang quét</strong> và nhập link
            GitHub cần quét.
          </span>
          <button
            type="button"
            onClick={onBackToScanner}
            className="px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-400/40 text-amber-100 font-semibold transition-colors"
          >
            Quét repo thật →
          </button>
        </div>
      )}

      {usedAiFallback && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              <p className="font-semibold text-amber-100">
                Gemini AI chưa chạy ở phiên này — Hệ thống đã tự động chuyển sang Code Engine cục bộ
              </p>
              <p className="text-amber-200/90">
                Nguyên nhân:{" "}
                <span className="font-mono text-amber-100">
                  {report.telemetry?.aiFallbackReason ??
                    "Không kết nối được Gemini API hoặc chưa nhập API Key."}
                </span>
              </p>
            </div>
          </div>
          {onOpenSettings && (
            <button
              type="button"
              onClick={onOpenSettings}
              className="px-3 py-1.5 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-400/40 text-amber-100 font-semibold transition-colors shrink-0"
            >
              Cấu hình &amp; Kiểm tra Key →
            </button>
          )}
        </div>
      )}

      {/* Verdict Banner */}
      <div
        className={`rounded-2xl p-5 sm:p-6 border ${meta.borderClass} bg-surface/90 shadow-xl space-y-4`}
      >
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`px-2.5 py-1 rounded-lg text-xs font-extrabold tracking-wide ${meta.solidBadgeClass}`}
              >
                {report.levelLabel}
              </span>
              {report.repoUrl.startsWith("local://") ? (
                <span className="text-xs font-mono text-emerald-300 bg-emerald-500/10 px-2 py-1 rounded-md border border-emerald-500/30">
                  PROJECT .ZIP LOCAL ({report.repoUrl.replace(/^local:\/\//, "")})
                </span>
              ) : (
                <span className="text-xs font-mono text-gray-400 bg-obsidian px-2 py-1 rounded-md border border-borderSubtle">
                  {report.branch} @ {report.commit}
                </span>
              )}
              <span
                className={`text-xs font-mono px-2 py-1 rounded-md border ${
                  isAiMode
                    ? "bg-blue-500/10 text-blue-300 border-blue-500/30"
                    : usedAiFallback
                      ? "bg-amber-500/10 text-amber-300 border-amber-500/30"
                      : "bg-sky-500/10 text-sky-300 border-sky-500/30"
                }`}
              >
                {isAiMode
                  ? `AI: ${report.aiSummary.modelLabel}`
                  : usedAiFallback
                    ? "Code Engine (AI Fallback)"
                    : "Thuần Code (AI: Tắt)"}
              </span>
            </div>
            <h1 className="text-xl sm:text-2xl font-bold text-white font-mono">
              {report.repo}
            </h1>
          </div>

          <div className="flex items-center gap-4 self-start lg:self-auto">
            <div className="lg:text-right">
              <p className="text-[11px] uppercase tracking-wider text-gray-400">
                Điểm rủi ro
              </p>
              <p className={`text-3xl font-extrabold font-mono ${meta.textClass}`}>
                {report.score}
                <span className="text-sm text-gray-500">/100</span>
              </p>
            </div>
          </div>
        </div>

        <div
          className={`p-4 rounded-xl ${meta.bgSoftClass} border ${meta.borderClass} flex items-start gap-3`}
        >
          {report.level === "low" ? (
            <ShieldCheck className={`w-5 h-5 ${meta.textClass} shrink-0 mt-0.5`} />
          ) : (
            <OctagonAlert className={`w-5 h-5 ${meta.textClass} shrink-0 mt-0.5`} />
          )}
          <div>
            <p className={`text-sm font-bold ${meta.textClass}`}>{report.actionTitle}</p>
            <p className="text-xs sm:text-sm text-gray-200 mt-0.5">{report.actionDesc}</p>
          </div>
        </div>
      </div>

      {/* 4 KPI Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="glass-card rounded-xl p-4">
          <p className="text-xs text-gray-400 mb-2">Cảnh báo theo cấp độ</p>
          <div className="flex flex-wrap items-center gap-2 font-mono text-xs font-bold">
            <span className="px-2 py-1 rounded bg-risk-critical/15 text-risk-critical">
              {report.kpis.counts.critical} Đỏ
            </span>
            <span className="px-2 py-1 rounded bg-risk-high/15 text-risk-high">
              {report.kpis.counts.high} Cam
            </span>
            <span className="px-2 py-1 rounded bg-risk-medium/15 text-risk-medium">
              {report.kpis.counts.medium} Vàng
            </span>
            <span className="px-2 py-1 rounded bg-risk-low/15 text-risk-low">
              {report.kpis.counts.low} Xanh
            </span>
          </div>
        </div>

        <div className="glass-card rounded-xl p-4">
          <p className="text-xs text-gray-400 mb-1">Tín hiệu tin cậy Repo</p>
          <p className="text-sm font-semibold text-white">{report.kpis.trust}</p>
        </div>

        <div className="glass-card rounded-xl p-4">
          <p className="text-xs text-gray-400 mb-1">Rủi ro Dependency (OSV)</p>
          <p className="text-sm font-semibold text-white">{report.kpis.deps}</p>
        </div>

        <div className="glass-card rounded-xl p-4">
          <p className="text-xs text-gray-400 mb-1">Phạm vi quét tĩnh</p>
          <p className="text-sm font-semibold text-white">{report.kpis.files}</p>
        </div>
      </div>

      {/* Real Scan Telemetry Strip (Transparent proof of work across files, LOC, OSV, and layer timings) */}
      {report.telemetry && (
        <div className="rounded-xl px-4 py-3 bg-obsidian/80 border border-borderSubtle flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono text-gray-400">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span>
              <strong className="text-emerald-400">
                {report.telemetry.totalLinesScanned.toLocaleString("en-US")}
              </strong>{" "}
              dòng đã đọc ({(report.telemetry.totalBytesRead / 1024).toFixed(1)} KB RAM)
            </span>
            <span>•</span>
            <span>
              <strong className="text-gray-200">{report.telemetry.scannedCodeFiles}</strong> file
              code/script +{" "}
              <strong className="text-gray-200">
                {report.telemetry.scannedConfigAndDocFiles}
              </strong>{" "}
              config/doc +{" "}
              <strong className="text-gray-200">{report.telemetry.binaryFiles}</strong> binary
              {report.telemetry.skippedLockOrMapFiles > 0
                ? ` (${report.telemetry.skippedLockOrMapFiles} lockfile chỉ soi URL)`
                : ""}
            </span>
            <span>•</span>
            <span>
              OSV đã tra:{" "}
              <strong className="text-blue-300">{report.telemetry.osvPackagesQueried}</strong> gói
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {report.telemetry.usedAiFallback && (
              <span
                title={report.telemetry.aiFallbackReason}
                className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30"
              >
                AI Fallback → Code Engine
              </span>
            )}
            <span className="text-gray-500">
              L1 {report.telemetry.layer1Ms}ms • L2 {report.telemetry.layer2Ms}ms • L3{" "}
              {report.telemetry.layer3Ms}ms (Tổng {report.telemetry.totalMs}ms)
            </span>
          </div>
        </div>
      )}

      {/* Executive Summary Card (README vs Reality — works for BOTH Gemini AI & Deterministic Code Engine) */}
      <div className="glass-card rounded-2xl p-5 border border-blue-500/25 bg-gradient-to-r from-blue-950/20 via-surface to-surface">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2">
            <div
              className={`w-7 h-7 rounded-lg flex items-center justify-center ${
                isAiMode
                  ? "bg-blue-500/20 text-blue-400"
                  : "bg-sky-500/20 text-sky-400"
              }`}
            >
              {isAiMode ? (
                <Sparkles className="w-4 h-4" />
              ) : (
                <Code2 className="w-4 h-4" />
              )}
            </div>
            <h2 className="text-sm font-bold text-white">
              {isAiMode
                ? `Phân tích ngữ cảnh từ ${report.aiSummary.modelLabel}`
                : usedAiFallback
                  ? "Phân tích & Đối chiếu bằng Code Engine (Do Gemini AI chưa kết nối)"
                  : "Phân tích & Đối chiếu tự động bằng Code Engine (AI: Tắt)"}
            </h2>
          </div>

          <span className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-blue-500/15 text-blue-300 border border-blue-500/30">
            {report.aiSummary.confidence}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs sm:text-sm">
          <div className="p-3.5 rounded-xl bg-obsidian/70 border border-borderSubtle">
            <p className="text-[11px] uppercase tracking-wider text-gray-400 font-semibold mb-1">
              Mục đích công bố (README)
            </p>
            <p className="text-gray-300 leading-relaxed">{report.aiSummary.claimed}</p>
          </div>
          <div className={`p-3.5 rounded-xl bg-obsidian/70 border ${meta.borderClass}`}>
            <p
              className={`text-[11px] uppercase tracking-wider ${meta.textClass} font-semibold mb-1`}
            >
              Hành vi thực tế phát hiện được
            </p>
            <p className="text-gray-200 leading-relaxed">{report.aiSummary.actual}</p>
          </div>
        </div>
      </div>

      {/* 4 Sub-Tabs Navigation */}
      <div className="border-b border-borderSubtle flex items-center gap-2 overflow-x-auto pb-px">
        <button
          type="button"
          onClick={() => setActiveTab("findings")}
          className={tabBtnClass("findings")}
        >
          <Bug className="w-4 h-4" />
          <span>Phát hiện &amp; Soi Code</span>
          <span className="px-1.5 py-0.5 rounded-full text-[11px] font-mono bg-gray-800 text-gray-300">
            {report.findings.length}
          </span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab("tree")}
          className={tabBtnClass("tree")}
        >
          <FolderTree className="w-4 h-4" />
          <span>Điểm nổ &amp; Cây thư mục</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab("deps")}
          className={tabBtnClass("deps")}
        >
          <Package className="w-4 h-4" />
          <span>Thư viện &amp; OSV</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab("sandbox")}
          className={tabBtnClass("sandbox")}
        >
          <Box className="w-4 h-4" />
          <span>Chạy cô lập &amp; Xuất báo cáo</span>
        </button>
      </div>

      {/* Active Sub-Tab Content */}
      {activeTab === "findings" && (
        <FindingsSplitTab findings={report.findings} usedAiFallback={usedAiFallback} />
      )}
      {activeTab === "tree" && <FileTreeTab tree={report.tree} />}
      {activeTab === "deps" && <DependenciesTab deps={report.deps} />}
      {activeTab === "sandbox" && (
        <SandboxExportTab report={report} onNotify={onNotify} />
      )}
    </section>
  );
}
