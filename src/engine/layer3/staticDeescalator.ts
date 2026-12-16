import type { RawFinding } from "@/engine/types";

export interface DeescalationDecision {
  shouldDeescalate: boolean;
  isFalsePositive: boolean;
  newSeverity: "low";
  newWeight: number;
  reasonVi: string;
}

const SAFE_STATIC_DEV_COMMANDS =
  /^\s*(?:git\s+(?:--version|status|rev-parse|describe|branch|log)|tsc\b|eslint\b|prettier\b|which\s+[a-z0-9_-]+|uname\s+-[a-z]+|rustc\s+--version|cargo\s+--version|node\s+-v|python3?\s+--version|ffmpeg\s+-version)\s*$/i;

const SHELL_METACHARS = /[;&|`$<>]/;

/**
 * Deterministic Anti-False-Positive De-escalator (AI-Off equivalent).
 * NEVER de-escalates physical malware traps marked with isHardFloor = true.
 */
export function evaluateStaticDeescalation(
  finding: RawFinding,
  fileContent?: string
): DeescalationDecision | null {
  // Hard Floor Gate: NEVER downgrade physical malware traps
  if (finding.isHardFloor) {
    return null;
  }

  const snippetText = finding.code.map((c) => c.text).join("\n");
  const targetLine = finding.code.find((c) => c.num === finding.line)?.text ?? snippetText;

  // 1. Safe JWT / Base64 JSON parsing or Authorization: Basic header
  if (finding.ruleId === "OBF-004" || finding.ruleId === "OBF-005") {
    const isJwtDecode =
      /JSON\.parse\s*\(\s*(?:Buffer\.from|atob)\s*\(/.test(targetLine) ||
      /Authorization["']?\s*[:=]\s*["'`]Basic\s+/i.test(targetLine);
    const hasNoExecSink = !/\b(eval|exec|Function|child_process|subprocess)\b/.test(
      fileContent ?? snippetText
    );
    if (isJwtDecode && hasNoExecSink) {
      return {
        shouldDeescalate: true,
        isFalsePositive: true,
        newSeverity: "low",
        newWeight: 0,
        reasonVi:
          "Đã tự động hạ bậc an toàn: chuỗi Base64 chỉ dùng để giải mã JWT/JSON hoặc header xác thực, không đi vào hàm thực thi động.",
      };
    }
  }

  // 2. Static constant dev-tool shell invocation (e.g. execSync("git --version"))
  if (finding.ruleId === "HOOK-001" || finding.ruleId === "HOOK-003" || finding.ruleId === "HOOK-004") {
    const literalCmdMatch = /(?:execSync|exec|spawnSync|Command::new)\s*\(\s*["'`]([^"'`]+)["'`]/.exec(
      targetLine
    );
    if (literalCmdMatch) {
      const cmd = literalCmdMatch[1];
      if (!SHELL_METACHARS.test(cmd) && SAFE_STATIC_DEV_COMMANDS.test(cmd)) {
        return {
          shouldDeescalate: true,
          isFalsePositive: true,
          newSeverity: "low",
          newWeight: 5,
          reasonVi: `Đã tự động hạ bậc: lệnh hằng tĩnh "${cmd}" là công cụ kiểm tra môi trường phát triển hợp lệ, không ghép biến mạng hay nối lệnh nguy hiểm.`,
        };
      }
    }
  }

  return null;
}
