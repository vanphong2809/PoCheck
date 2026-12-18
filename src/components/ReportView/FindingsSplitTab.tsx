"use client";

import React, { useMemo, useState } from "react";
import { Code2, Eye, EyeOff, FileCode2, Sparkles } from "lucide-react";
import type { Finding, RiskSeverity, ScanLayer } from "@/types/scan";

interface FindingsSplitTabProps {
  findings: Finding[];
  usedAiFallback?: boolean;
}

export interface XRaySegment {
  kind: "text" | "unicode" | "bidi" | "whitespace";
  value: string;
}

const SEV_BADGE_CLASS: Record<RiskSeverity, string> = {
  critical: "bg-risk-critical/15 text-risk-critical border-risk-critical/30",
  high: "bg-risk-high/15 text-risk-high border-risk-high/30",
  medium: "bg-risk-medium/15 text-risk-medium border-risk-medium/30",
  low: "bg-risk-low/15 text-risk-low border-risk-low/30",
};

function isInvisibleUnicode(cp: number): boolean {
  return (
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    (cp >= 0xe0100 && cp <= 0xe01ef) ||
    (cp >= 0xe0000 && cp <= 0xe007f) ||
    (cp >= 0x200b && cp <= 0x200f) ||
    cp === 0xfeff
  );
}

function isBidiCp(cp: number): boolean {
  return (
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069) ||
    cp === 0x061c
  );
}

/**
 * Tokenize a code line into visible text and X-Ray highlight pills for:
 *  - Invisible Unicode Variation Selectors / Zero-Width / Tag clusters ([U+FE01 × 48])
 *  - Trojan Source BiDi controls ([BiDi U+202E])
 *  - Off-screen padding ([··· 340 DẤU CÁCH ẨN ···] / [··· 30 TAB ẨN ···])
 */
export function tokenizeCodeLineForXRay(line: string): XRaySegment[] {
  const segments: XRaySegment[] = [];
  let textBuf = "";
  let i = 0;

  const flushText = () => {
    if (textBuf) {
      segments.push({ kind: "text", value: textBuf });
      textBuf = "";
    }
  };

  while (i < line.length) {
    const cp = line.codePointAt(i) ?? 0;
    const step = cp > 0xffff ? 2 : 1;

    // 1. BiDi control character
    if (isBidiCp(cp)) {
      flushText();
      segments.push({
        kind: "bidi",
        value: `[BiDi U+${cp.toString(16).toUpperCase().padStart(4, "0")}]`,
      });
      i += step;
      continue;
    }

    // 2. Invisible Unicode / Variation Selector cluster
    if (isInvisibleUnicode(cp)) {
      let count = 0;
      const firstHex = `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
      let j = i;
      while (j < line.length) {
        const nextCp = line.codePointAt(j) ?? 0;
        if (!isInvisibleUnicode(nextCp)) break;
        count++;
        j += nextCp > 0xffff ? 2 : 1;
      }
      // Single U+FE0F after an emoji is benign — only highlight clusters >= 2 or zero-width/tags
      if (count >= 2 || cp !== 0xfe0f) {
        flushText();
        segments.push({
          kind: "unicode",
          value: count > 1 ? `[${firstHex} × ${count}]` : `[${firstHex}]`,
        });
        i = j;
        continue;
      }
    }

    // 3. Long space padding (>= 40 spaces)
    if (line[i] === " ") {
      let j = i;
      while (j < line.length && line[j] === " ") j++;
      const runLen = j - i;
      if (runLen >= 40) {
        flushText();
        segments.push({
          kind: "whitespace",
          value: `[··· ${runLen} DẤU CÁCH ẨN ···]`,
        });
        i = j;
        continue;
      }
    }

    // 4. Long tab padding (>= 12 tabs)
    if (line[i] === "\t") {
      let j = i;
      while (j < line.length && line[j] === "\t") j++;
      const runLen = j - i;
      if (runLen >= 12) {
        flushText();
        segments.push({
          kind: "whitespace",
          value: `[··· ${runLen} TAB ẨN ···]`,
        });
        i = j;
        continue;
      }
    }

    textBuf += line.slice(i, i + step);
    i += step;
  }

  flushText();
  return segments;
}

export function FindingsSplitTab({ findings, usedAiFallback = false }: FindingsSplitTabProps) {
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [layerFilter, setLayerFilter] = useState<string>("all");
  const [xrayEnabled, setXrayEnabled] = useState<boolean>(true);
  const [selectedId, setSelectedId] = useState<string | null>(findings[0]?.id ?? null);

  const filtered = useMemo(() => {
    return findings.filter((f) => {
      const matchSev = severityFilter === "all" || f.severity === severityFilter;
      const matchLayer = layerFilter === "all" || String(f.layer) === layerFilter;
      return matchSev && matchLayer;
    });
  }, [findings, severityFilter, layerFilter]);

  const activeFinding =
    filtered.find((f) => f.id === selectedId) ?? filtered[0] ?? null;

  const lineHighlightClass = (hl?: "critical" | "high" | "medium") => {
    if (hl === "critical") return "code-line-highlight-critical";
    if (hl === "high") return "code-line-highlight-high";
    if (hl === "medium") return "code-line-highlight-medium";
    return "";
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
      {/* Left Column: Dual-Filter Findings List */}
      <div className="lg:col-span-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="bg-surface border border-borderSubtle rounded-lg px-2.5 py-1.5 text-xs text-gray-200 focus:outline-none focus:border-blue-500"
            >
              <option value="all">Tất cả mức độ</option>
              <option value="critical">Cấp 4 • Critical</option>
              <option value="high">Cấp 3 • High</option>
              <option value="medium">Cấp 2 • Medium</option>
              <option value="low">Cấp 1 • Low</option>
            </select>

            <select
              value={layerFilter}
              onChange={(e) => setLayerFilter(e.target.value)}
              className="bg-surface border border-borderSubtle rounded-lg px-2.5 py-1.5 text-xs text-gray-200 focus:outline-none focus:border-blue-500"
            >
              <option value="all">Tất cả các lớp</option>
              <option value="1">Lớp 1: Điểm nổ &amp; Metadata</option>
              <option value="2">Lớp 2: Quét tĩnh &amp; OSV</option>
              <option value="3">Lớp 3: Thẩm định &amp; Giải mã</option>
            </select>
          </div>

          <span className="text-[11px] font-mono text-gray-400">
            {filtered.length}/{findings.length} mục
          </span>
        </div>

        <div className="space-y-2.5 max-h-[540px] overflow-y-auto pr-1">
          {filtered.length === 0 ? (
            <div className="p-6 text-center text-xs text-gray-500 glass-card rounded-xl">
              Không có phát hiện nào khớp bộ lọc hiện tại.
            </div>
          ) : (
            filtered.map((f) => {
              const isSelected = activeFinding?.id === f.id;
              return (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setSelectedId(f.id)}
                  className={`w-full text-left p-4 rounded-xl border transition-all ${
                    isSelected
                      ? "bg-surfaceHover border-blue-500 shadow-lg shadow-blue-900/20"
                      : "glass-card border-borderSubtle hover:bg-surfaceHover"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-1.5">
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${
                          SEV_BADGE_CLASS[f.severity]
                        }`}
                      >
                        {f.severity}
                      </span>
                      <span className="text-[10px] font-mono text-gray-400 bg-obsidian px-1.5 py-0.5 rounded border border-borderSubtle">
                        {f.ruleId}
                      </span>
                    </div>
                    <span className="text-[11px] font-mono text-gray-400">
                      Lớp {f.layer as ScanLayer} • {f.tag}
                    </span>
                  </div>
                  <p className="text-sm font-semibold text-white leading-snug">
                    {f.title}
                  </p>
                  <p className="text-xs font-mono text-gray-400 mt-1.5 truncate">
                    {f.file}:{f.line}
                  </p>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Right Column: Code X-Ray Inspector + Decode/Explanation Panel */}
      <div className="lg:col-span-7">
        {activeFinding ? (
          <div className="glass-card rounded-2xl overflow-hidden border border-borderSubtle flex flex-col">
            {/* Code Header */}
            <div className="px-4 py-3 bg-obsidian/90 border-b border-borderSubtle flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <FileCode2 className="w-4 h-4 text-blue-400 shrink-0" />
                <span className="font-mono text-xs text-white truncate">
                  {activeFinding.file}
                </span>
                <span className="text-xs font-mono text-gray-500 shrink-0">
                  Dòng {activeFinding.line}
                </span>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => setXrayEnabled((v) => !v)}
                  className={`px-2 py-0.5 rounded text-[11px] font-mono font-semibold border flex items-center gap-1 transition-colors ${
                    xrayEnabled
                      ? "bg-amber-500/15 text-amber-300 border-amber-500/40"
                      : "bg-gray-800 text-gray-400 border-borderSubtle"
                  }`}
                  title="Bật/tắt chế độ soi ký tự ẩn Unicode & khoảng trắng đẩy dòng"
                >
                  {xrayEnabled ? (
                    <Eye className="w-3 h-3" />
                  ) : (
                    <EyeOff className="w-3 h-3" />
                  )}
                  <span>X-Ray: {xrayEnabled ? "BẬT" : "TẮT"}</span>
                </button>
                <span className="px-2 py-0.5 rounded bg-gray-800 text-[11px] font-mono text-gray-300">
                  {activeFinding.ruleId}
                </span>
              </div>
            </div>

            {/* Code Lines with Inline X-Ray Steganography Highlighting */}
            <div className="bg-terminalBg py-3 overflow-x-auto font-mono text-xs leading-relaxed">
              {activeFinding.code.length === 0 ? (
                <div className="px-4 py-3 text-gray-500 italic">
                  Phát hiện từ metadata hoặc cấu trúc tệp (không có trích đoạn dòng code).
                </div>
              ) : (
                activeFinding.code.map((line) => {
                  const segments = xrayEnabled
                    ? tokenizeCodeLineForXRay(line.text)
                    : [{ kind: "text" as const, value: line.text }];
                  return (
                    <div
                      key={`${activeFinding.id}-${line.num}`}
                      className={`flex items-start px-3 py-0.5 ${lineHighlightClass(
                        line.highlight
                      )}`}
                    >
                      <span className="w-9 shrink-0 select-none text-gray-600 text-right pr-3">
                        {line.num}
                      </span>
                      <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                        <span className="text-gray-200 whitespace-pre">
                          {segments.map((seg, idx) => {
                            if (seg.kind === "text") {
                              return <React.Fragment key={idx}>{seg.value}</React.Fragment>;
                            }
                            if (seg.kind === "whitespace") {
                              return (
                                <span
                                  key={idx}
                                  className="inline-block mx-0.5 px-1.5 py-0.2 rounded bg-amber-500/25 text-amber-200 border border-amber-500/50 text-[10px] font-bold"
                                >
                                  {seg.value}
                                </span>
                              );
                            }
                            return (
                              <span
                                key={idx}
                                className="inline-block mx-0.5 px-1.5 py-0.2 rounded bg-risk-critical/30 text-red-200 border border-risk-critical/60 text-[10px] font-bold"
                              >
                                {seg.value}
                              </span>
                            );
                          })}
                        </span>
                        {line.xrayBadge && (
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                              line.xrayBadge.tone === "critical"
                                ? "bg-risk-critical/25 text-red-200 border border-risk-critical/40"
                                : "bg-amber-500/20 text-amber-200 border border-amber-500/40"
                            }`}
                          >
                            {line.xrayBadge.label}
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            {/* Decode & Analysis Box (Adapts cleanly to AI ON vs AI OFF) */}
            <div className="p-4 bg-blue-950/20 border-t border-blue-500/20 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-blue-400 text-xs font-bold uppercase tracking-wider">
                  {activeFinding.aiDecode.mode === "gemini-ai" ? (
                    <>
                      <Sparkles className="w-4 h-4" />
                      <span>Gemini Giải mã &amp; Phân tích</span>
                    </>
                  ) : (
                    <>
                      <Code2 className="w-4 h-4 text-sky-400" />
                      <span className="text-sky-300">
                        {usedAiFallback
                          ? "Code Engine Giải mã & Phân tích (AI Fallback)"
                          : "Code Engine Giải mã & Phân tích (AI: Tắt)"}
                      </span>
                    </>
                  )}
                </div>
                {activeFinding.isDeescalated && (
                  <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 text-[10px] font-semibold border border-emerald-500/30">
                    Đã hạ bậc an toàn
                  </span>
                )}
              </div>

              <div className="p-3 rounded-lg bg-obsidian border border-borderSubtle font-mono text-xs text-amber-300 break-all">
                {activeFinding.aiDecode.decoded}
              </div>
              <p className="text-xs sm:text-sm text-gray-300 leading-relaxed">
                {activeFinding.aiDecode.reason}
              </p>
            </div>
          </div>
        ) : (
          <div className="glass-card rounded-2xl p-8 text-center text-sm text-gray-400">
            Chọn một phát hiện bên trái để xem chi tiết mã nguồn và phân tích giải mã.
          </div>
        )}
      </div>
    </div>
  );
}
