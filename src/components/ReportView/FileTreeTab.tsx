"use client";

import React from "react";
import { FileCode } from "lucide-react";
import type { FileTreeItem } from "@/types/scan";

interface FileTreeTabProps {
  tree: FileTreeItem[];
}

export function FileTreeTab({ tree }: FileTreeTabProps) {
  return (
    <div className="glass-card rounded-2xl p-5 space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-borderSubtle pb-3">
        <div>
          <h3 className="text-sm font-semibold text-white">
            Cây thư mục &amp; Điểm nổ tự động thực thi (Auto-run)
          </h3>
          <p className="text-xs text-gray-400">
            Các file được gắn nhãn đỏ/cam có khả năng tự chạy khi cài đặt hoặc mở IDE.
          </p>
        </div>
        <div className="flex items-center gap-3 text-[11px]">
          <span className="flex items-center gap-1 text-risk-critical">
            <span className="w-2 h-2 rounded-full bg-risk-critical" />
            Auto-run / Độc hại
          </span>
          <span className="flex items-center gap-1 text-risk-high">
            <span className="w-2 h-2 rounded-full bg-risk-high" />
            Entropy cao / Binary
          </span>
          <span className="flex items-center gap-1 text-gray-400">
            <span className="w-2 h-2 rounded-full bg-gray-600" />
            Bình thường
          </span>
        </div>
      </div>

      <div className="font-mono text-xs sm:text-sm space-y-1.5">
        {tree.map((item) => {
          const iconColor =
            item.status === "critical"
              ? "text-risk-critical"
              : item.status === "high"
                ? "text-risk-high"
                : item.status === "medium"
                  ? "text-risk-medium"
                  : item.badge
                    ? "text-risk-low"
                    : "text-gray-500";

          const badgeClass =
            item.status === "critical"
              ? "bg-risk-critical/15 text-risk-critical border border-risk-critical/30 font-bold"
              : item.status === "high"
                ? "bg-risk-high/15 text-risk-high border border-risk-high/30 font-bold"
                : item.status === "medium"
                  ? "bg-risk-medium/15 text-risk-medium border border-risk-medium/30 font-bold"
                  : "bg-risk-low/15 text-risk-low font-medium";

          return (
            <div
              key={item.name}
              className="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-obsidian/60 border border-borderSubtle/60 hover:border-borderSubtle"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <FileCode className={`w-4 h-4 shrink-0 ${iconColor}`} />
                <span
                  className={`truncate ${
                    item.status !== "clean"
                      ? "text-white font-semibold"
                      : "text-gray-400"
                  }`}
                >
                  {item.name}
                </span>
              </div>
              {item.badge && (
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-sans shrink-0 ${badgeClass}`}
                >
                  {item.badge}
                </span>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
