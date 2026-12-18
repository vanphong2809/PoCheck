"use client";

import React, { useState } from "react";
import {
  CheckCircle2,
  Code2,
  KeyRound,
  Loader2,
  RotateCcw,
  Save,
  ShieldCheck,
  Sparkles,
  XCircle,
} from "lucide-react";
import {
  DEFAULT_SCAN_SETTINGS,
  GEMINI_MODEL_OPTIONS,
  getActiveApiModelId,
} from "@/config/defaultRulesConfig";
import type { ScanSettings } from "@/types/scan";

interface SettingsViewProps {
  settings: ScanSettings;
  onUpdateSettings: (partial: Partial<ScanSettings>) => void;
  onSaveSettings: () => void;
}

export function SettingsView({
  settings,
  onUpdateSettings,
  onSaveSettings,
}: SettingsViewProps) {
  const [testingKey, setTestingKey] = useState(false);
  const [liveModels, setLiveModels] = useState<Array<{ id: string; displayName: string }>>([]);
  const [keyTestStatus, setKeyTestStatus] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);

  const handleReset = () => {
    onUpdateSettings(DEFAULT_SCAN_SETTINGS);
    setKeyTestStatus(null);
  };

  const handleTestGeminiKey = async () => {
    setTestingKey(true);
    setKeyTestStatus(null);
    try {
      const res = await fetch("/api/models", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          apiKey: settings.geminiApiKey,
          testModelId: getActiveApiModelId(settings),
          allowNeonCascade: settings.geminiModel === "Gemini Neon" || !settings.geminiModel,
        }),
      });
      const data = (await res.json()) as {
        ok?: boolean;
        message?: string;
        error?: string;
        models?: Array<{ id: string; displayName: string }>;
      };
      if (Array.isArray(data.models) && data.models.length > 0) {
        setLiveModels(data.models);
      }
      if (res.ok && data.ok) {
        setKeyTestStatus({
          ok: true,
          message: data.message ?? "Kết nối & gọi thử Gemini AI thành công!",
        });
      } else {
        setKeyTestStatus({
          ok: false,
          message: data.error ?? "Không thể xác thực Gemini API Key.",
        });
      }
    } catch {
      setKeyTestStatus({
        ok: false,
        message: "Lỗi kết nối mạng tới /api/models.",
      });
    } finally {
      setTestingKey(false);
    }
  };

  return (
    <section className="fade-in max-w-4xl mx-auto space-y-6">
      <div>
        <h1 className="text-xl sm:text-2xl font-bold text-white">
          Cấu hình AI &amp; Bộ luật phát hiện
        </h1>
        <p className="text-sm text-gray-400 mt-1">
          Bật/tắt Model AI ở Lớp 3, tùy chỉnh khóa API và độ nhạy của các lớp quét mã độc.
        </p>
      </div>

      {/* Card 1: AI Mode Master Toggle + Gemini & GitHub API */}
      <div className="glass-card rounded-2xl p-5 sm:p-6 space-y-5">
        <div className="flex items-center justify-between gap-4 border-b border-borderSubtle pb-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-blue-400" />
            <span>Kết nối AI Gemini &amp; GitHub API</span>
          </h2>
          <span
            className={`px-2.5 py-1 rounded-lg text-[11px] font-mono font-semibold border ${
              settings.aiEnabled
                ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                : "bg-sky-500/15 text-sky-300 border-sky-500/30"
            }`}
          >
            {settings.aiEnabled ? "AI: ĐANG BẬT" : "AI: TẮT (THUẦN CODE)"}
          </span>
        </div>

        {/* Master Switch: Enable / Disable AI Model */}
        <div className="p-4 rounded-xl bg-obsidian border border-borderSubtle flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              {settings.aiEnabled ? (
                <Sparkles className="w-4 h-4 text-blue-400" />
              ) : (
                <Code2 className="w-4 h-4 text-sky-400" />
              )}
              <p className="text-sm font-semibold text-white">
                Sử dụng Model AI thẩm định Lớp 3 (Enable AI Model)
              </p>
            </div>
            <p className="text-xs text-gray-400 leading-relaxed">
              {settings.aiEnabled
                ? "Đang dùng Gemini AI để giải mã payload phức tạp, đối chiếu README vs. Code và hạ bậc cảnh báo ngữ cảnh."
                : "Đang chạy Bộ Thẩm Định & Giải Mã Thuần Code (0 token, offline): tự động giải mã Base64/Hex/Zlib/Unicode, đối chiếu ma trận README và hạ bậc lệnh tĩnh."}
            </p>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={settings.aiEnabled}
            onClick={() => onUpdateSettings({ aiEnabled: !settings.aiEnabled })}
            className={`relative inline-flex h-7 w-12 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors focus:outline-none ${
              settings.aiEnabled ? "bg-blue-600" : "bg-gray-700"
            }`}
          >
            <span
              className={`pointer-events-none inline-block h-6 w-6 transform rounded-full bg-white shadow transition duration-200 ${
                settings.aiEnabled ? "translate-x-5" : "translate-x-0"
              }`}
            />
          </button>
        </div>

        {/* Gemini Key & Model Controls (Dimmed cleanly when AI is disabled) */}
        <div
          className={`space-y-4 transition-opacity ${
            settings.aiEnabled ? "opacity-100" : "opacity-45 pointer-events-none select-none"
          }`}
        >
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="block text-xs font-medium text-gray-300">
                  Gemini API Key
                </label>
                <button
                  type="button"
                  disabled={testingKey}
                  onClick={handleTestGeminiKey}
                  className="text-[11px] font-medium text-blue-400 hover:text-blue-300 disabled:opacity-50 flex items-center gap-1 transition-colors"
                >
                  {testingKey ? (
                    <>
                      <Loader2 className="w-3 h-3 animate-spin" />
                      <span>Đang kiểm tra...</span>
                    </>
                  ) : (
                    <span>Kiểm tra Key</span>
                  )}
                </button>
              </div>
              <input
                type="password"
                value={settings.geminiApiKey}
                onChange={(e) => {
                  onUpdateSettings({ geminiApiKey: e.target.value });
                  if (keyTestStatus) setKeyTestStatus(null);
                }}
                placeholder="AIzaSy..."
                className="w-full px-3.5 py-2.5 bg-obsidian border border-borderSubtle rounded-xl text-xs font-mono text-white placeholder-gray-500 focus:outline-none focus:border-blue-500"
              />
              {keyTestStatus && (
                <p
                  className={`mt-1.5 text-[11px] flex items-center gap-1.5 ${
                    keyTestStatus.ok ? "text-emerald-400" : "text-risk-critical"
                  }`}
                >
                  {keyTestStatus.ok ? (
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  ) : (
                    <XCircle className="w-3.5 h-3.5 shrink-0" />
                  )}
                  <span>{keyTestStatus.message}</span>
                </p>
              )}
            </div>

            <div>
              <label className="block text-xs font-medium text-gray-300 mb-1.5">
                Chọn Model Gemini (Lớp 3)
              </label>
              <select
                value={settings.geminiModel}
                onChange={(e) => onUpdateSettings({ geminiModel: e.target.value })}
                className="w-full px-3.5 py-2.5 bg-obsidian border border-borderSubtle rounded-xl text-xs font-mono text-white focus:outline-none focus:border-blue-500"
              >
                <optgroup label="Preset khuyên dùng">
                  {GEMINI_MODEL_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </optgroup>
                {(liveModels.length > 0 ||
                  (settings.geminiModel.startsWith("gemini-") &&
                    !GEMINI_MODEL_OPTIONS.some((o) => o.value === settings.geminiModel))) && (
                  <optgroup label="Model trực tiếp từ API Key của bạn">
                    {settings.geminiModel.startsWith("gemini-") &&
                      !liveModels.some((m) => m.id === settings.geminiModel) && (
                        <option value={settings.geminiModel}>{settings.geminiModel}</option>
                      )}
                    {liveModels.map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.id} — {m.displayName}
                      </option>
                    ))}
                  </optgroup>
                )}
              </select>
            </div>
          </div>

          {settings.geminiModel === "Custom Model" && (
            <div>
              <label className="block text-xs font-medium text-gray-300 mb-1.5">
                Custom Gemini Model ID
              </label>
              <input
                type="text"
                value={settings.customGeminiModel}
                onChange={(e) => onUpdateSettings({ customGeminiModel: e.target.value })}
                placeholder="Ví dụ: gemini-2.5-pro-preview-06-05"
                className="w-full px-3.5 py-2.5 bg-obsidian border border-borderSubtle rounded-xl text-xs font-mono text-white placeholder-gray-500 focus:outline-none focus:border-blue-500"
              />
            </div>
          )}
        </div>

        {/* GitHub Token (Always active regardless of AI toggle) */}
        <div className="pt-2 border-t border-borderSubtle">
          <label className="block text-xs font-medium text-gray-300 mb-1.5">
            GitHub Personal Access Token (Tùy chọn)
          </label>
          <input
            type="password"
            value={settings.githubToken}
            onChange={(e) => onUpdateSettings({ githubToken: e.target.value })}
            placeholder="ghp_xxxxxxxxxxxxxxxxxxxx"
            className="w-full px-3.5 py-2.5 bg-obsidian border border-borderSubtle rounded-xl text-xs font-mono text-white placeholder-gray-500 focus:outline-none focus:border-blue-500"
          />
          <p className="text-[11px] text-gray-500 mt-1">
            Giúp tăng giới hạn tải archive từ 60 lên 5.000 lượt/giờ và hỗ trợ quét repo
            private. Khóa chỉ lưu cục bộ trong trình duyệt máy bạn.
          </p>
        </div>
      </div>

      {/* Card 2: Detection Rules Config */}
      <div className="glass-card rounded-2xl p-5 sm:p-6 space-y-5">
        <h2 className="text-sm font-semibold text-white flex items-center gap-2 border-b border-borderSubtle pb-3">
          <ShieldCheck className="w-4 h-4 text-emerald-400" />
          <span>Bộ luật quét Lớp 1 &amp; Lớp 2 (Luôn hoạt động cả khi tắt AI)</span>
        </h2>

        <div className="space-y-4">
          <label className="flex items-center justify-between gap-4 cursor-pointer">
            <div>
              <p className="text-sm font-medium text-gray-200">
                Quét Auto-run Hooks (
                <code className="font-mono text-xs text-blue-400">.vscode/tasks.json</code>,{" "}
                <code className="font-mono text-xs text-blue-400">.cursor/mcp.json</code>,{" "}
                <code className="font-mono text-xs text-blue-400">postinstall</code>)
              </p>
              <p className="text-xs text-gray-400">
                Gắn cờ Đỏ/Cam ngay nếu phát hiện lệnh shell tự chạy khi mở IDE, AI Agent
                hoặc cài gói.
              </p>
            </div>
            <input
              type="checkbox"
              checked={settings.enableAutoRunHooks}
              onChange={(e) =>
                onUpdateSettings({ enableAutoRunHooks: e.target.checked })
              }
              className="w-5 h-5 accent-blue-500 rounded cursor-pointer shrink-0"
            />
          </label>

          <label className="flex items-center justify-between gap-4 pt-3 border-t border-borderSubtle cursor-pointer">
            <div>
              <p className="text-sm font-medium text-gray-200">
                Tra cứu lỗ hổng &amp; Typosquatting qua OSV.dev
              </p>
              <p className="text-xs text-gray-400">
                Kiểm tra chéo toàn bộ thư viện trong{" "}
                <code className="font-mono text-xs">package.json</code>,{" "}
                <code className="font-mono text-xs">requirements.txt</code>,{" "}
                <code className="font-mono text-xs">Cargo.toml</code>,{" "}
                <code className="font-mono text-xs">go.mod</code>.
              </p>
            </div>
            <input
              type="checkbox"
              checked={settings.enableOsvAndTyposquatting}
              onChange={(e) =>
                onUpdateSettings({ enableOsvAndTyposquatting: e.target.checked })
              }
              className="w-5 h-5 accent-blue-500 rounded cursor-pointer shrink-0"
            />
          </label>

          <label className="flex items-center justify-between gap-4 pt-3 border-t border-borderSubtle cursor-pointer">
            <div>
              <p className="text-sm font-medium text-gray-200">
                So sánh Fork Diff tự động với repo gốc
              </p>
              <p className="text-xs text-gray-400">
                Ưu tiên soi các tệp mới chèn thêm hoặc bị chỉnh sửa trong các repository
                fork.
              </p>
            </div>
            <input
              type="checkbox"
              checked={settings.enableForkDiff}
              onChange={(e) => onUpdateSettings({ enableForkDiff: e.target.checked })}
              className="w-5 h-5 accent-blue-500 rounded cursor-pointer shrink-0"
            />
          </label>

          {/* Entropy Slider */}
          <div className="pt-3 border-t border-borderSubtle space-y-2">
            <div className="flex items-center justify-between">
              <p className="text-sm font-medium text-gray-200">
                Ngưỡng Shannon Entropy phát hiện code làm rối (Obfuscated)
              </p>
              <span className="px-2 py-0.5 rounded bg-blue-500/15 text-blue-400 font-mono text-xs font-semibold">
                {settings.entropyThreshold.toFixed(1)}
              </span>
            </div>
            <input
              type="range"
              min="4.0"
              max="7.5"
              step="0.1"
              value={settings.entropyThreshold}
              onChange={(e) =>
                onUpdateSettings({ entropyThreshold: parseFloat(e.target.value) })
              }
              className="w-full accent-blue-500 cursor-pointer"
            />
            <div className="flex justify-between text-[11px] text-gray-500">
              <span>4.0 (Nhạy cao)</span>
              <span>5.8 (Khuyến nghị)</span>
              <span>7.5 (Chỉ bắt mã nén cực nặng)</span>
            </div>
          </div>

          {/* Sensitive Domains */}
          <div className="pt-3 border-t border-borderSubtle">
            <label className="block text-sm font-medium text-gray-200 mb-1.5">
              Tên miền / Webhook nhạy cảm (Data Exfiltration)
            </label>
            <textarea
              rows={2}
              value={settings.sensitiveDomains}
              onChange={(e) => onUpdateSettings({ sensitiveDomains: e.target.value })}
              className="w-full px-3.5 py-2.5 bg-obsidian border border-borderSubtle rounded-xl text-xs font-mono text-gray-300 focus:outline-none focus:border-blue-500"
            />
          </div>
        </div>

        <div className="pt-2 flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={handleReset}
            className="px-4 py-2.5 rounded-xl bg-obsidian hover:bg-surfaceHover border border-borderSubtle text-gray-300 text-xs font-medium flex items-center gap-2 transition-all"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Khôi phục mặc định</span>
          </button>

          <button
            type="button"
            onClick={onSaveSettings}
            className="px-5 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold flex items-center gap-2 shadow-lg shadow-blue-600/20 transition-all"
          >
            <Save className="w-4 h-4" />
            <span>Lưu cấu hình</span>
          </button>
        </div>
      </div>
    </section>
  );
}
