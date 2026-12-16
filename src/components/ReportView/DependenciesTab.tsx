"use client";

import React from "react";
import type { DependencyAuditItem } from "@/types/scan";

interface DependenciesTabProps {
  deps: DependencyAuditItem[];
}

export function DependenciesTab({ deps }: DependenciesTabProps) {
  return (
    <div className="glass-card rounded-2xl overflow-hidden">
      <div className="px-5 py-4 border-b border-borderSubtle">
        <h3 className="text-sm font-semibold text-white">
          Kiểm tra thư viện qua OSV.dev &amp; Bộ lọc Typosquatting
        </h3>
        <p className="text-xs text-gray-400 mt-0.5">
          Phát hiện gói độc hại (MAL-*), gói giả mạo tên tương tự và lỗ hổng CVE đã biết.
        </p>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-borderSubtle text-[11px] uppercase tracking-wider text-gray-400 bg-obsidian/50">
              <th className="py-3 px-5">Gói thư viện</th>
              <th className="py-3 px-4">Phiên bản</th>
              <th className="py-3 px-4">Trạng thái</th>
              <th className="py-3 px-5">Chi tiết phân tích</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderSubtle text-sm">
            {deps.length === 0 ? (
              <tr>
                <td colSpan={4} className="py-8 px-5 text-center text-xs text-gray-500">
                  Không phát hiện tệp manifest thư viện trong repository này.
                </td>
              </tr>
            ) : (
              deps.map((d) => {
                const statusBadge =
                  d.status === "critical" ? (
                    <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-risk-critical/15 text-risk-critical">
                      Độc hại / OSV
                    </span>
                  ) : d.status === "high" ? (
                    <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-risk-high/15 text-risk-high">
                      Typosquatting
                    </span>
                  ) : d.status === "medium" ? (
                    <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-risk-medium/15 text-risk-medium">
                      Cần kiểm tra
                    </span>
                  ) : (
                    <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-risk-low/15 text-risk-low">
                      An toàn
                    </span>
                  );

                return (
                  <tr key={`${d.name}-${d.version}`} className="hover:bg-surfaceHover/50">
                    <td className="py-3.5 px-5 font-mono text-white font-medium">
                      {d.name}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-xs text-gray-400">
                      {d.version}
                    </td>
                    <td className="py-3.5 px-4">{statusBadge}</td>
                    <td className="py-3.5 px-5 text-xs text-gray-300">{d.detail}</td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
