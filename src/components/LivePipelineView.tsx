"use client";

import React, { useEffect, useRef } from "react";
import { ArrowLeft, ArrowRight, CheckCircle2, Clock, Loader2, XCircle } from "lucide-react";
import type { LayerStatus, PipelineLogEntry } from "@/types/scan";

interface LivePipelineViewProps {
  repoTitle: string;
  aiEnabled: boolean;
  activeModelLabel: string;
  progress: number;
  layerStatuses: {
    1: LayerStatus;
    2: LayerStatus;
    3: LayerStatus;
  };
  logs: PipelineLogEntry[];
  isDemoMode?: boolean;
  errorMessage?: string | null;
  onSkip: () => void;
  onCancel?: () => void;
}

export function LivePipelineView({
  repoTitle,
  aiEnabled,
  activeModelLabel,
  progress,
  layerStatuses,
  logs,
  isDemoMode = false,
  errorMessage = null,
  onSkip,
  onCancel,
}: LivePipelineViewProps) {
  const logsEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs]);

  const cardClass = (status: LayerStatus) => {
    if (status === "running") {
      return "glass-card rounded-xl p-4 border border-blue-500/60 bg-blue-950/20 transition-all";
    }
    if (status === "done") {
      return "glass-card rounded-xl p-4 border border-emerald-500/40 transition-all";
    }
    if (status === "error") {
      return "glass-card rounded-xl p-4 border border-risk-critical/50 bg-risk-critical/10 transition-all";
    }
    return "glass-card rounded-xl p-4 border border-borderSubtle transition-all";
  };

  const renderStatus = (status: LayerStatus) => {
    if (status === "running") {
      return (
        <span className="text-xs font-medium text-blue-400 flex items-center gap-1">
          <Loader2 className="w-3.5 h-3.5 animate-spin" />
          Đang quét
        </span>
      );
    }
    if (status === "done") {
      return (
        <span className="text-xs font-medium text-emerald-400 flex items-center gap-1">
          <CheckCircle2 className="w-3.5 h-3.5" />
          Hoàn tất
        </span>
      );
    }
    if (status === "error") {
      return (
        <span className="text-xs font-medium text-risk-critical flex items-center gap-1">
          <XCircle className="w-3.5 h-3.5" />
          Lỗi
        </span>
      );
    }
    return (
      <span className="text-xs font-medium text-gray-500 flex items-center gap-1">
        <Clock className="w-3.5 h-3.5" />
        Đang chờ
      </span>
    );
  };

  const logToneClass = (tone: PipelineLogEntry["tone"]) => {
    switch (tone) {
      case "success":
        return "text-emerald-400 font-semibold";
      case "info":
        return "text-blue-400";
      case "warn":
        return "text-amber-300";
      case "error":
        return "text-risk-critical";
      default:
        return "text-gray-300";
    }
  };

  return (
    <section className="fade-in max-w-4xl mx-auto space-y-6 py-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-blue-400 text-xs font-mono mb-1">
            <span className="w-2 h-2 rounded-full bg-blue-400 animate-ping" />
            <span>
              ZERO-CLONE PIPELINE ACTIVE •{" "}
              {aiEnabled ? activeModelLabel.toUpperCase() : "DETERMINISTIC CODE ENGINE"}
            </span>
          </div>
          <h2 className="text-xl sm:text-2xl font-bold text-white font-mono">
            {repoTitle}
          </h2>
        </div>
        {isDemoMode ? (
          <button
            type="button"
            onClick={onSkip}
            className="px-4 py-2 rounded-xl bg-surface hover:bg-surfaceHover border border-borderSubtle text-xs font-medium text-gray-300 hover:text-white flex items-center gap-2 self-start sm:self-auto transition-all"
          >
            <span>Bỏ qua &amp; Xem kết quả</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        ) : (
          <button
            type="button"
            onClick={onCancel ?? onSkip}
            className="px-4 py-2 rounded-xl bg-surface hover:bg-surfaceHover border border-borderSubtle text-xs font-medium text-gray-300 hover:text-white flex items-center gap-2 self-start sm:self-auto transition-all"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>{errorMessage ? "Quay lại bộ quét" : "Hủy & Quay lại"}</span>
          </button>
        )}
      </div>

      {errorMessage && (
        <div className="rounded-xl border border-risk-critical/50 bg-risk-critical/10 px-4 py-3 text-xs text-red-200 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <XCircle className="w-4 h-4 text-risk-critical shrink-0" />
            <span>{errorMessage}</span>
          </div>
        </div>
      )}

      {/* 3-Layer Stepper Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className={cardClass(layerStatuses[1])}>
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-mono font-semibold text-gray-400">LỚP 1</span>
            {renderStatus(layerStatuses[1])}
          </div>
          <h3 className="text-sm font-semibold text-white">Soi Điểm nổ &amp; Metadata</h3>
          <p className="text-xs text-gray-400 mt-1">
            Tải archive .tar.gz vào RAM, quét auto-run hooks IDE/MCP, binary ẩn &amp; fork
            diff.
          </p>
        </div>

        <div className={cardClass(layerStatuses[2])}>
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-mono font-semibold text-gray-400">LỚP 2</span>
            {renderStatus(layerStatuses[2])}
          </div>
          <h3 className="text-sm font-semibold text-white">Quét tĩnh &amp; Dependency</h3>
          <p className="text-xs text-gray-400 mt-1">
            Quét Unicode tàng hình, khoảng trắng dài, Shannon Entropy, Tam giác hành vi
            &amp; OSV.dev.
          </p>
        </div>

        <div className={cardClass(layerStatuses[3])}>
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-mono font-semibold text-gray-400">LỚP 3</span>
            {renderStatus(layerStatuses[3])}
          </div>
          <h3 className="text-sm font-semibold text-white">
            {aiEnabled ? `Thẩm định ${activeModelLabel}` : "Giải mã & Thẩm định Code"}
          </h3>
          <p className="text-xs text-gray-400 mt-1">
            {aiEnabled
              ? "Đối chiếu README với hành vi code thực tế, giải mã payload bị ẩn bằng Gemini AI."
              : "Giải mã đệ quy Base64/Hex/Zlib/Unicode, đối chiếu ma trận README & hạ bậc tĩnh (0 token)."}
          </p>
        </div>
      </div>

      {/* Progress Bar */}
      <div className="w-full bg-surface rounded-full h-2 overflow-hidden border border-borderSubtle">
        <div
          className="bg-gradient-to-r from-blue-500 to-indigo-500 h-2 rounded-full transition-all duration-300"
          style={{ width: `${Math.min(100, Math.max(5, progress))}%` }}
        />
      </div>

      {/* Live Terminal Log Feed */}
      <div className="rounded-2xl bg-terminalBg border border-borderSubtle overflow-hidden shadow-2xl">
        <div className="px-4 py-2.5 bg-surface/80 border-b border-borderSubtle flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span className="w-3 h-3 rounded-full bg-red-500/80" />
            <span className="w-3 h-3 rounded-full bg-yellow-500/80" />
            <span className="w-3 h-3 rounded-full bg-green-500/80" />
            <span className="ml-2 text-xs font-mono text-gray-400">
              pocheck-engine — live audit stream
            </span>
          </div>
          <span className="text-[11px] font-mono text-gray-500">
            NO_EXEC_SANDBOX=true
          </span>
        </div>
        <div className="p-4 h-64 overflow-y-auto font-mono text-xs space-y-1.5">
          {logs.map((entry) => (
            <div key={entry.id} className={logToneClass(entry.tone)}>
              &gt; {entry.text}
            </div>
          ))}
          <div ref={logsEndRef} />
        </div>
      </div>
    </section>
  );
}
