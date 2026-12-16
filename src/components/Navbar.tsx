"use client";

import React from "react";
import { Cpu, FileWarning, Radar, ShieldAlert, Sliders } from "lucide-react";
import { getActiveModelLabel, getSeverityMeta } from "@/config/defaultRulesConfig";
import type { RiskSeverity, ScanSettings, ScreenName } from "@/types/scan";

interface NavbarProps {
  activeScreen: ScreenName;
  onNavigate: (screen: ScreenName) => void;
  settings: ScanSettings;
  currentReportLevel: RiskSeverity;
}

export function Navbar({
  activeScreen,
  onNavigate,
  settings,
  currentReportLevel,
}: NavbarProps) {
  const reportDotClass = getSeverityMeta(currentReportLevel).dotClass;
  const activeModelLabel = getActiveModelLabel(settings);

  const navBtnClass = (isActive: boolean) =>
    isActive
      ? "px-3 py-1.5 rounded-lg text-xs sm:text-sm font-medium transition-all flex items-center gap-1.5 bg-blue-600/20 text-blue-400 border border-blue-500/30"
      : "px-3 py-1.5 rounded-lg text-xs sm:text-sm font-medium transition-all flex items-center gap-1.5 text-gray-400 hover:text-white border border-transparent";

  return (
    <header className="sticky top-0 z-40 border-b border-borderSubtle bg-obsidian/90 backdrop-blur-md">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
        {/* Brand Logo */}
        <button
          type="button"
          onClick={() => onNavigate("scanner")}
          className="flex items-center gap-2.5 group focus:outline-none"
        >
          <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-blue-600 to-indigo-600 flex items-center justify-center shadow-lg shadow-blue-900/30 group-hover:scale-105 transition-transform">
            <ShieldAlert className="w-5 h-5 text-white" />
          </div>
          <div className="text-left">
            <div className="flex items-center gap-2">
              <span className="font-bold text-white tracking-tight text-base">
                PoCheck
              </span>
              <span className="hidden sm:inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono font-medium bg-blue-500/15 text-blue-400 border border-blue-500/20">
                ZERO-CLONE
              </span>
            </div>
            <p className="text-[11px] text-gray-400 hidden sm:block">
              3-Layer Auditor + Dual Engine
            </p>
          </div>
        </button>

        {/* Center Segmented Nav */}
        <nav className="flex items-center gap-1 sm:gap-2 bg-surface/80 p-1 rounded-xl border border-borderSubtle">
          <button
            type="button"
            onClick={() => onNavigate("scanner")}
            className={navBtnClass(
              activeScreen === "scanner" || activeScreen === "scanning"
            )}
          >
            <Radar className="w-4 h-4" />
            <span>Quét Repo</span>
          </button>
          <button
            type="button"
            onClick={() => onNavigate("report")}
            className={navBtnClass(activeScreen === "report")}
          >
            <FileWarning className="w-4 h-4" />
            <span>Báo cáo</span>
            <span
              className={`hidden sm:inline-block w-2 h-2 rounded-full ${reportDotClass}`}
            />
          </button>
          <button
            type="button"
            onClick={() => onNavigate("settings")}
            className={navBtnClass(activeScreen === "settings")}
          >
            <Sliders className="w-4 h-4" />
            <span className="hidden sm:inline">Cấu hình &amp; Luật</span>
            <span className="sm:hidden">Cài đặt</span>
          </button>
        </nav>

        {/* Right AI Mode Status Indicator */}
        <button
          type="button"
          onClick={() => onNavigate("settings")}
          title={
            settings.aiEnabled && !settings.geminiApiKey.trim()
              ? "AI đang bật nhưng chưa nhập Gemini API Key -> Hệ thống sẽ tự động chuyển về chế độ Thuần Code. Bấm để nhập Key."
              : "Bấm để bật/tắt AI hoặc thay đổi cấu hình"
          }
          className="hidden md:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-surface hover:bg-surfaceHover border border-borderSubtle text-xs font-mono text-gray-300 transition-colors"
        >
          {settings.aiEnabled ? (
            settings.geminiApiKey.trim() ? (
              <>
                <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
                <span>{activeModelLabel}</span>
              </>
            ) : (
              <>
                <span className="w-2 h-2 rounded-full bg-amber-400" />
                <span className="text-amber-300">{activeModelLabel} (Chưa có Key → Auto Code)</span>
              </>
            )
          ) : (
            <>
              <Cpu className="w-3.5 h-3.5 text-sky-400" />
              <span className="text-sky-300">{activeModelLabel}</span>
            </>
          )}
        </button>
      </div>
    </header>
  );
}
