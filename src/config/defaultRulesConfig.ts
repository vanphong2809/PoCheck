import type { RiskSeverity, ScanSettings } from "@/types/scan";

export const SETTINGS_STORAGE_KEY = "pocheck_settings_v1";
export const HISTORY_STORAGE_KEY = "pocheck_scan_history_v1";

export const GEMINI_MODEL_OPTIONS = [
  {
    value: "Gemini Neon",
    apiModelId: "gemini-2.5-pro",
    label: "Gemini Neon (Tự động ưu tiên Pro → Flash nếu hết Quota)",
  },
  {
    value: "Gemini 2.5 Flash",
    apiModelId: "gemini-2.5-flash",
    label: "Gemini 2.5 Flash (Nhanh & Tương thích tốt Free Tier)",
  },
  {
    value: "Gemini 2.5 Pro",
    apiModelId: "gemini-2.5-pro",
    label: "Gemini 2.5 Pro (Phân tích chuyên sâu)",
  },
  {
    value: "Gemini 2.0 Flash",
    apiModelId: "gemini-2.0-flash",
    label: "Gemini 2.0 Flash (Dự phòng tốc độ cao)",
  },
  {
    value: "Custom Model",
    apiModelId: "",
    label: "Tùy chỉnh tên Model ID...",
  },
] as const;

export const DEFAULT_SCAN_SETTINGS: ScanSettings = {
  aiEnabled: true,
  geminiApiKey: "",
  geminiModel: "Gemini Neon",
  customGeminiModel: "",
  githubToken: "",
  enableAutoRunHooks: true,
  enableOsvAndTyposquatting: true,
  enableForkDiff: true,
  entropyThreshold: 5.8,
  sensitiveDomains:
    "discord.com/api/webhooks, api.telegram.org/bot, pastebin.com/raw, webhook.site, pipedream.net, ngrok-free.app, trycloudflare.com",
};

export function getActiveModelLabel(settings: ScanSettings): string {
  if (!settings.aiEnabled) {
    return "AI: Tắt • Code Engine";
  }
  if (settings.geminiModel === "Custom Model" && settings.customGeminiModel.trim()) {
    return settings.customGeminiModel.trim();
  }
  return settings.geminiModel || "Gemini Neon";
}

export function getActiveApiModelId(settings: ScanSettings): string {
  if (settings.geminiModel === "Custom Model" && settings.customGeminiModel.trim()) {
    return settings.customGeminiModel.trim();
  }
  const matched = GEMINI_MODEL_OPTIONS.find((opt) => opt.value === settings.geminiModel);
  if (matched?.apiModelId) {
    return matched.apiModelId;
  }
  const trimmed = (settings.geminiModel || "").trim().replace(/^models\//, "");
  if (trimmed.startsWith("gemini-")) {
    return trimmed;
  }
  return "gemini-2.5-pro";
}

export function getSeverityMeta(level: RiskSeverity) {
  switch (level) {
    case "critical":
      return {
        tierLabel: "Cấp 4 • Đỏ",
        fullLabel: "CẤP 4 — CRITICAL (NGUY HIỂM CAO)",
        shortTag: "CRITICAL",
        textClass: "text-risk-critical",
        bgSoftClass: "bg-risk-critical/15",
        borderClass: "border-risk-critical/40",
        solidBadgeClass: "bg-risk-critical text-white",
        dotClass: "bg-risk-critical",
      };
    case "high":
      return {
        tierLabel: "Cấp 3 • Cam",
        fullLabel: "CẤP 3 — HIGH (ĐÁNG NGỜ MẠNH)",
        shortTag: "HIGH",
        textClass: "text-risk-high",
        bgSoftClass: "bg-risk-high/15",
        borderClass: "border-risk-high/40",
        solidBadgeClass: "bg-risk-high text-white",
        dotClass: "bg-risk-high",
      };
    case "medium":
      return {
        tierLabel: "Cấp 2 • Vàng",
        fullLabel: "CẤP 2 — MEDIUM (CẦN LƯU Ý)",
        shortTag: "MEDIUM",
        textClass: "text-risk-medium",
        bgSoftClass: "bg-risk-medium/15",
        borderClass: "border-risk-medium/40",
        solidBadgeClass: "bg-risk-medium text-obsidian",
        dotClass: "bg-risk-medium",
      };
    case "low":
    default:
      return {
        tierLabel: "Cấp 1 • Xanh",
        fullLabel: "CẤP 1 — CLEAN (ÍT RỦI RO)",
        shortTag: "CLEAN",
        textClass: "text-risk-low",
        bgSoftClass: "bg-risk-low/15",
        borderClass: "border-risk-low/40",
        solidBadgeClass: "bg-risk-low text-obsidian",
        dotClass: "bg-risk-low",
      };
  }
}
