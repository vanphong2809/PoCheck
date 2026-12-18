"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import { CheckCircle2, Info } from "lucide-react";
import { LivePipelineView } from "@/components/LivePipelineView";
import { Navbar } from "@/components/Navbar";
import { ReportView } from "@/components/ReportView";
import { ScannerView } from "@/components/ScannerView";
import { SettingsView } from "@/components/SettingsView";
import {
  DEFAULT_SCAN_SETTINGS,
  getActiveModelLabel,
  HISTORY_STORAGE_KEY,
  SETTINGS_STORAGE_KEY,
} from "@/config/defaultRulesConfig";
import {
  buildDemoReport,
  buildInitialDemoHistory,
  type DemoPresetKey,
} from "@/data/demoReports";
import type {
  LayerStatus,
  PipelineLogEntry,
  ScanHistoryItem,
  ScanReport,
  ScanSettings,
  ScreenName,
} from "@/types/scan";

interface ToastItem {
  id: string;
  message: string;
  tone: "success" | "info";
}

export default function HomePage() {
  const [screen, setScreen] = useState<ScreenName>("scanner");
  const [settings, setSettings] = useState<ScanSettings>(DEFAULT_SCAN_SETTINGS);
  const [repoUrl, setRepoUrl] = useState("");
  const [branch, setBranch] = useState("");

  const [history, setHistory] = useState<ScanHistoryItem[]>(() =>
    buildInitialDemoHistory(DEFAULT_SCAN_SETTINGS)
  );
  const [activeReport, setActiveReport] = useState<ScanReport>(() =>
    buildDemoReport("critical", DEFAULT_SCAN_SETTINGS)
  );

  // Live Pipeline State (Real SSE /api/scan + Instant Demo Presets)
  const [scanningRepoTitle, setScanningRepoTitle] = useState(
    "dev-tools-x/auto-env-sync"
  );
  const [scanProgress, setScanProgress] = useState(5);
  const [layerStatuses, setLayerStatuses] = useState<{
    1: LayerStatus;
    2: LayerStatus;
    3: LayerStatus;
  }>({ 1: "pending", 2: "pending", 3: "pending" });
  const [pipelineLogs, setPipelineLogs] = useState<PipelineLogEntry[]>([]);
  const [isDemoScanActive, setIsDemoScanActive] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const timersRef = useRef<ReturnType<typeof setTimeout>[]>([]);
  const abortControllerRef = useRef<AbortController | null>(null);

  const clearPipelineTimers = useCallback(() => {
    timersRef.current.forEach((t) => clearTimeout(t));
    timersRef.current = [];
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
      abortControllerRef.current = null;
    }
  }, []);

  // Load persisted Settings & History from localStorage on mount
  useEffect(() => {
    try {
      const savedSettings = localStorage.getItem(SETTINGS_STORAGE_KEY);
      let loadedSettings = DEFAULT_SCAN_SETTINGS;
      if (savedSettings) {
        loadedSettings = {
          ...DEFAULT_SCAN_SETTINGS,
          ...(JSON.parse(savedSettings) as Partial<ScanSettings>),
        };
        setSettings(loadedSettings);
        setActiveReport(buildDemoReport("critical", loadedSettings));
      }

      const savedHistory = localStorage.getItem(HISTORY_STORAGE_KEY);
      if (savedHistory) {
        const parsed = JSON.parse(savedHistory) as ScanHistoryItem[];
        if (Array.isArray(parsed) && parsed.length > 0) {
          setHistory(parsed);
        }
      } else {
        setHistory(buildInitialDemoHistory(loadedSettings));
      }
    } catch {
      // Ignore storage read errors in restricted browsers
    }

    return () => clearPipelineTimers();
  }, [clearPipelineTimers]);

  const showToast = useCallback((message: string, tone: "success" | "info" = "success") => {
    const id = `${Date.now()}-${Math.random()}`;
    setToasts((prev) => [...prev, { id, message, tone }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3200);
  }, []);

  const handleUpdateSettings = useCallback((partial: Partial<ScanSettings>) => {
    setSettings((prev) => {
      const next = { ...prev, ...partial };
      try {
        localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage write errors
      }
      return next;
    });
  }, []);

  const handleSaveSettings = useCallback(() => {
    try {
      localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
    } catch {
      // Ignore storage write errors
    }
    showToast(
      settings.aiEnabled
        ? `Đã lưu cấu hình (${getActiveModelLabel(settings)})!`
        : "Đã lưu cấu hình — Chế độ Thuần Code (AI: Tắt)!",
      "success"
    );
  }, [settings, showToast]);

  const handleNavigate = useCallback(
    (next: ScreenName) => {
      if (screen === "scanning" && next === "report" && !isDemoScanActive && !scanError) {
        showToast("Đang quét repository — vui lòng chờ hoàn tất để xem báo cáo thực tế.", "info");
        return;
      }
      if (next !== "scanning") {
        clearPipelineTimers();
      }
      setScreen(next);
      window.scrollTo({ top: 0, behavior: "smooth" });
    },
    [clearPipelineTimers, isDemoScanActive, scanError, screen, showToast]
  );

  const runDemoPipeline = useCallback(
    (key: DemoPresetKey) => {
      clearPipelineTimers();
      setIsDemoScanActive(true);
      setScanError(null);
      const report = buildDemoReport(key, settings);
      setActiveReport(report);
      setScanningRepoTitle(report.repo);
      setScanProgress(5);
      setLayerStatuses({ 1: "pending", 2: "pending", 3: "pending" });
      setPipelineLogs([]);
      setScreen("scanning");

      const activeModel = getActiveModelLabel(settings);
      const l3Log = settings.aiEnabled
        ? `[L3-GEMINI] Gửi lát cắt điểm nóng + README sang ${activeModel} để giải mã & thẩm định ngữ cảnh...`
        : `[L3-CODE] AI đang tắt -> Chạy DeterministicDecoder (Base64/Hex/Zlib/Unicode) + Ma trận README vs. Reality...`;

      const steps: Array<{
        delay: number;
        progress: number;
        layer: 1 | 2 | 3;
        status: LayerStatus;
        log: string;
        tone: PipelineLogEntry["tone"];
      }> = [
        {
          delay: 180,
          progress: 18,
          layer: 1,
          status: "running",
          log: `[L1] Kết nối GitHub API -> Tải gói ${report.repo}@${report.branch}.tar.gz vào RAM (Zero-Clone)...`,
          tone: "normal",
        },
        {
          delay: 680,
          progress: 38,
          layer: 1,
          status: "done",
          log: `[L1] Hoàn tất giải nén ảo trong RAM. Kiểm tra .vscode, .cursor/mcp.json, postinstall & Fork Diff...`,
          tone: "normal",
        },
        {
          delay: 1120,
          progress: 58,
          layer: 2,
          status: "running",
          log: `[L2] Quét Unicode tàng hình, khoảng trắng dài, Shannon Entropy (>= ${settings.entropyThreshold.toFixed(1)}) & Tam giác hành vi...`,
          tone: "normal",
        },
        {
          delay: 1700,
          progress: 74,
          layer: 2,
          status: "done",
          log: `[L2] Tra cứu danh sách thư viện qua OSV.dev Batch API -> Hoàn tất lọc nghi vấn.`,
          tone: "normal",
        },
        {
          delay: 2150,
          progress: 90,
          layer: 3,
          status: "running",
          log: l3Log,
          tone: "info",
        },
        {
          delay: 2900,
          progress: 100,
          layer: 3,
          status: "done",
          log: `[DONE] Tổng hợp điểm rủi ro: ${report.score}/100 (${report.levelLabel}). Đang mở báo cáo...`,
          tone: "success",
        },
      ];

      steps.forEach((s, idx) => {
        const timer = setTimeout(() => {
          setScanProgress(s.progress);
          setLayerStatuses((prev) => ({ ...prev, [s.layer]: s.status }));
          setPipelineLogs((prev) => [
            ...prev,
            { id: `log-${idx}-${Date.now()}`, text: s.log, tone: s.tone },
          ]);
        }, s.delay);
        timersRef.current.push(timer);
      });

      const finishTimer = setTimeout(() => {
        setScreen("report");
      }, 3350);
      timersRef.current.push(finishTimer);
    },
    [clearPipelineTimers, settings]
  );

  const saveReportToHistory = useCallback((report: ScanReport) => {
    const newItem: ScanHistoryItem = {
      id: report.id,
      repo: report.repo,
      branch: report.branch,
      level: report.level,
      score: report.score,
      summary: report.actionDesc,
      scannedAt: "Vừa xong",
      adjudicatorMode: report.adjudicatorMode,
      report,
    };
    setHistory((prev) => {
      const next = [newItem, ...prev.filter((h) => h.repo !== report.repo)].slice(0, 15);
      try {
        localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore quota errors
      }
      return next;
    });
  }, []);

  const consumeSseScanStream = useCallback(
    async (
      initialTitle: string,
      initialLog: string,
      requestFactory: (signal: AbortSignal) => Promise<Response>
    ) => {
      clearPipelineTimers();
      setIsDemoScanActive(false);
      setScanError(null);
      setScanningRepoTitle(initialTitle);
      setScanProgress(5);
      setLayerStatuses({ 1: "running", 2: "pending", 3: "pending" });
      setPipelineLogs([
        {
          id: `init-${Date.now()}`,
          text: initialLog,
          tone: "normal",
        },
      ]);
      setScreen("scanning");

      const controller = new AbortController();
      abortControllerRef.current = controller;

      try {
        const response = await requestFactory(controller.signal);

        if (!response.ok || !response.body) {
          let errText = `Không thể bắt đầu phiên quét (HTTP ${response.status}).`;
          try {
            const errJson = (await response.json()) as { error?: string };
            if (errJson.error) errText = errJson.error;
          } catch {
            // ignore
          }
          throw new Error(errText);
        }

        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          const frames = buffer.split("\n\n");
          buffer = frames.pop() ?? "";

          for (const frame of frames) {
            const dataLine = frame
              .split("\n")
              .find((l) => l.startsWith("data: "));
            if (!dataLine) continue;

            let evt: {
              type: string;
              repoTitle?: string;
              branch?: string;
              layer?: 1 | 2 | 3;
              status?: LayerStatus;
              progress?: number;
              text?: string;
              tone?: PipelineLogEntry["tone"];
              report?: ScanReport;
              message?: string;
            };
            try {
              evt = JSON.parse(dataLine.slice(6));
            } catch {
              continue;
            }

            if (evt.type === "meta" && evt.repoTitle) {
              setScanningRepoTitle(evt.repoTitle);
            } else if (evt.type === "layer" && evt.layer && evt.status) {
              setLayerStatuses((prev) => ({ ...prev, [evt.layer!]: evt.status! }));
            } else if (evt.type === "progress" && typeof evt.progress === "number") {
              setScanProgress(evt.progress);
            } else if (evt.type === "log" && evt.text) {
              setPipelineLogs((prev) => [
                ...prev,
                {
                  id: `sse-${Date.now()}-${Math.random()}`,
                  text: evt.text!,
                  tone: evt.tone ?? "normal",
                },
              ]);
            } else if (evt.type === "report" && evt.report) {
              setActiveReport(evt.report);
              saveReportToHistory(evt.report);
              const finishTimer = setTimeout(() => {
                setScreen("report");
              }, 450);
              timersRef.current.push(finishTimer);
            } else if (evt.type === "error" && evt.message) {
              setScanError(evt.message);
              setLayerStatuses((prev) => ({
                1: prev[1] === "running" ? "error" : prev[1],
                2: prev[2] === "running" ? "error" : prev[2],
                3: prev[3] === "running" ? "error" : prev[3],
              }));
              setPipelineLogs((prev) => [
                ...prev,
                { id: `err-${Date.now()}`, text: `[ERROR] ${evt.message}`, tone: "error" },
              ]);
              showToast(evt.message, "info");
            }
          }
        }
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        const msg =
          err instanceof Error ? err.message : "Đã xảy ra lỗi khi kết nối máy chủ quét.";
        setScanError(msg);
        setLayerStatuses((prev) => ({
          1: prev[1] === "running" ? "error" : prev[1],
          2: prev[2] === "running" ? "error" : prev[2],
          3: prev[3] === "running" ? "error" : prev[3],
        }));
        setPipelineLogs((prev) => [
          ...prev,
          { id: `err-${Date.now()}`, text: `[ERROR] ${msg}`, tone: "error" },
        ]);
        showToast(msg, "info");
      }
    },
    [clearPipelineTimers, saveReportToHistory, showToast]
  );

  const handleStartScan = useCallback(() => {
    const trimmed = repoUrl.trim();
    if (!trimmed) {
      showToast("Vui lòng nhập đường dẫn GitHub Repo!", "info");
      return;
    }
    const shortTitle = trimmed
      .replace(/^https?:\/\/(www\.)?github\.com\//i, "")
      .replace(/\.git$/i, "");

    void consumeSseScanStream(
      shortTitle,
      `[INIT] Khởi tạo luồng quét Zero-Clone SSE cho ${trimmed}...`,
      (signal) =>
        fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            repoUrl: trimmed,
            branch: branch.trim() || undefined,
            settings,
          }),
          signal,
        })
    );
  }, [branch, consumeSseScanStream, repoUrl, settings, showToast]);

  const handleStartArchiveScan = useCallback(
    (file: File) => {
      const formData = new FormData();
      formData.append("file", file);
      formData.append("settings", JSON.stringify(settings));

      void consumeSseScanStream(
        `local/${file.name}`,
        `[INIT] Tải tệp nén cục bộ "${file.name}" lên RAM để quét 3 lớp...`,
        (signal) =>
          fetch("/api/scan-archive", {
            method: "POST",
            body: formData,
            signal,
          })
      );
    },
    [consumeSseScanStream, settings]
  );

  const handleSkipScan = useCallback(() => {
    clearPipelineTimers();
    setScreen("report");
  }, [clearPipelineTimers]);

  const handleCancelScan = useCallback(() => {
    clearPipelineTimers();
    setScanError(null);
    setScreen("scanner");
  }, [clearPipelineTimers]);

  const handleOpenReport = useCallback(
    (report: ScanReport) => {
      clearPipelineTimers();
      setActiveReport(report);
      setScreen("report");
      window.scrollTo({ top: 0, behavior: "smooth" });
    },
    [clearPipelineTimers]
  );

  const handleSwitchDemoReport = useCallback(
    (key: DemoPresetKey) => {
      const report = buildDemoReport(key, settings);
      setActiveReport(report);
    },
    [settings]
  );

  const handleClearHistory = useCallback(() => {
    const fresh = buildInitialDemoHistory(settings);
    setHistory(fresh);
    try {
      localStorage.removeItem(HISTORY_STORAGE_KEY);
    } catch {
      // Ignore
    }
    showToast("Đã đặt lại danh sách lịch sử quét mẫu.", "info");
  }, [settings, showToast]);

  return (
    <div className="min-h-screen flex flex-col">
      <Navbar
        activeScreen={screen}
        onNavigate={handleNavigate}
        settings={settings}
        currentReportLevel={activeReport.level}
      />

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 sm:py-8">
        {screen === "scanner" && (
          <ScannerView
            repoUrl={repoUrl}
            branch={branch}
            onRepoUrlChange={setRepoUrl}
            onBranchChange={setBranch}
            settings={settings}
            onUpdateSettings={handleUpdateSettings}
            onStartScan={handleStartScan}
            onStartArchiveScan={handleStartArchiveScan}
            onRunDemo={runDemoPipeline}
            history={history}
            onOpenReport={handleOpenReport}
            onClearHistory={handleClearHistory}
          />
        )}

        {screen === "scanning" && (
          <LivePipelineView
            repoTitle={scanningRepoTitle}
            aiEnabled={settings.aiEnabled}
            activeModelLabel={getActiveModelLabel(settings)}
            progress={scanProgress}
            layerStatuses={layerStatuses}
            logs={pipelineLogs}
            isDemoMode={isDemoScanActive}
            errorMessage={scanError}
            onSkip={handleSkipScan}
            onCancel={handleCancelScan}
          />
        )}

        {screen === "report" && (
          <ReportView
            report={activeReport}
            onBackToScanner={() => handleNavigate("scanner")}
            onOpenSettings={() => handleNavigate("settings")}
            onSwitchDemoReport={handleSwitchDemoReport}
            onNotify={showToast}
          />
        )}

        {screen === "settings" && (
          <SettingsView
            settings={settings}
            onUpdateSettings={handleUpdateSettings}
            onSaveSettings={handleSaveSettings}
          />
        )}
      </main>

      {/* Toast Notifications */}
      <div className="fixed bottom-5 right-5 z-50 flex flex-col gap-2 pointer-events-none">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`pointer-events-auto px-4 py-3 rounded-xl border shadow-2xl text-xs font-medium flex items-center gap-2 fade-in ${
              t.tone === "success"
                ? "border-emerald-500/40 bg-surface text-emerald-300"
                : "border-blue-500/40 bg-surface text-blue-300"
            }`}
          >
            {t.tone === "success" ? (
              <CheckCircle2 className="w-4 h-4 shrink-0" />
            ) : (
              <Info className="w-4 h-4 shrink-0" />
            )}
            <span>{t.message}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
