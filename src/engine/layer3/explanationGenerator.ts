import type { RuleId } from "@/types/scan";
import type { RawFinding } from "@/engine/types";
import type { DecodedPayloadResult } from "./deterministicDecoder";

const RULE_EXPLANATIONS_VI: Record<RuleId, string> = {
  "IDE-001":
    "Cấu hình `.vscode/tasks.json` đặt `runOn: folderOpen` tự động kích hoạt lệnh hệ thống ngay khi bạn mở thư mục bằng VS Code/Cursor mà không cần chạy code.",
  "IDE-002":
    "`.vscode/settings.json` ghi đè đường dẫn trình thực thi hoặc bật lệnh tự chạy, có thể trỏ IDE sang tệp mã độc ngay khi khởi động workspace.",
  "IDE-003":
    "`.vscode/extensions.json` khuyến nghị cài extension không rõ nguồn gốc hoặc giả mạo nhà phát hành phổ biến (Extension Spoofing).",
  "IDE-004":
    "Dự án Xcode chứa Build Phase script tự động tải/thực thi mã lạ ngay khi biên dịch ứng dụng trên macOS.",
  "IDE-005":
    "Tệp giải pháp Visual Studio/JetBrains chứa PreBuildEvent hoặc startup task chạy lệnh ẩn lúc mở hoặc build dự án.",
  "IDE-006":
    "Tệp cấu hình môi trường tự nạp (`.envrc` / `.gitmodules` / `.git/hooks`) có thể chạy script ngay khi `cd` vào thư mục hoặc clone submodule.",
  "AI-001":
    "Bẫy MCPoison: tệp cấu hình MCP cho AI Coding Agent (Cursor/VS Code/Claude) khai báo server chạy lệnh shell tùy ý để chiếm quyền máy.",
  "AI-002":
    "Cấu hình tự động phê duyệt (`autoApprove` / hook) vô hiệu hóa bước hỏi xác nhận người dùng của AI Agent, cho phép thực thi lệnh không kiểm soát.",
  "AI-003":
    "Phát hiện MCP Tool Poisoning (nhúng chỉ thị đánh cắp tệp / thao túng chéo công cụ / Sleeper Rug-Pull trong docstring `@mcp.tool()`) hoặc Prompt Injection ẩn trong tài liệu AI.",
  "HOOK-001":
    "Hook vòng đời `package.json` (`preinstall`/`postinstall`) tự chạy ngay khi gõ `npm install`, là con đường lây nhiễm phổ biến nhất của mã độc Node.js.",
  "HOOK-002":
    "Tệp cài đặt Python (`setup.py` / `*.pth`) thực thi mã tùy ý ngay khi `pip install` hoặc mỗi lần khởi động Python interpreter.",
  "HOOK-003":
    "Tệp `build.rs` của Rust chạy lệnh mạng hoặc shell ngoài các crate biên dịch chuẩn ngay lúc `cargo build` / `rust-analyzer` nạp dự án.",
  "HOOK-004":
    "Chỉ thị `//go:generate` hoặc `CMakeLists.txt` gọi lệnh shell/tải tệp từ bên ngoài trong quá trình sinh mã hoặc cấu hình build.",
  "HOOK-005":
    "`Dockerfile` / `docker-compose.yml` gắn cờ đặc quyền nguy hiểm (`privileged`, mount `/` hoặc `docker.sock`) hoặc tải thực thi script lạ.",
  "OBF-001":
    "Kỹ thuật GlassWorm Steganography: giấu mã độc trong chuỗi ký tự Unicode Variation Selectors / Tags hoàn toàn vô hình trên trình soạn thảo.",
  "OBF-002":
    "Tấn công Trojan Source (ký tự điều khiển hai chiều BiDi) hoặc giả mạo tên biến bằng ký tự Cyrillic/Greek đồng hình để đánh lừa mắt người đọc.",
  "OBF-003":
    "Thủ thuật Off-Screen Whitespace: chèn hàng trăm dấu cách/tab đẩy câu lệnh `eval`/`exec` ra ngoài khung nhìn màn hình code.",
  "OBF-004":
    "Chuỗi giải mã đa tầng (Base64/Hex/Zlib/CharCode) truyền thẳng vào hàm thực thi động (`eval`/`exec`/`new Function`/PowerShell `-EncodedCommand`).",
  "OBF-005":
    "Chuỗi mã hóa có Shannon Entropy bất thường, tệp `.min.js` bất thường gọi API hệ thống hoặc ảnh `.svg` nhúng `<script>` thực thi.",
  "EXFIL-001":
    "Mã nguồn truy cập trực tiếp tệp khóa/bí mật hệ điều hành (`~/.ssh`, `~/.aws/credentials`, `.npmrc`, OS Keychain) nằm ngoài phạm vi dự án.",
  "EXFIL-002":
    "Dấu hiệu Infostealer: nhắm thẳng vào cơ sở dữ liệu mật khẩu trình duyệt (`Login Data`/`Cookies`) hoặc thư mục ví tiền mã hóa (MetaMask/Phantom/Solana).",
  "EXFIL-003":
    "Gắn cứng địa chỉ thu thập dữ liệu (Discord/Telegram Webhook, tunnel domain, IP công khai cổng lạ `:1224` hoặc Solana Memo C2) trong mã nguồn.",
  "EXFIL-004":
    "Phát hiện Reverse Shell trao quyền điều khiển dòng lệnh từ xa hoặc cơ chế bám trụ hệ điều hành (LaunchAgent, Registry Run, RAT).",
  "EXFIL-005":
    "Thu gom và xuất toàn bộ biến môi trường (`process.env` / `os.environ`) gửi ra ngoài mạng để đánh cắp API Key và Token hàng loạt.",
  "DEP-001":
    "Cơ sở dữ liệu OSV.dev cảnh báo gói phụ thuộc là mã độc đã xác nhận (`MAL-*`) hoặc chứa lỗ hổng nghiêm trọng.",
  "DEP-002":
    "Tên gói phụ thuộc sai lệch 1 ký tự so với thư viện nổi tiếng (Typosquatting / AI Slopsquatting) nhằm lừa cài nhầm gói độc hại.",
  "DEP-003":
    "Phụ thuộc tải trực tiếp từ URL ngoài hoặc bị tráo trường `resolved` trong lockfile (Lockfile Tarball Hijack) sang máy chủ không tin cậy.",
  "BIN-001":
    "Magic Bytes xác nhận tệp thực thi nhị phân (PE/ELF/Mach-O) bị gắn sẵn vào kho mã nguồn hoặc đội lốt tệp ảnh/văn bản.",
  "BIN-002":
    "Tệp nén đặt mật khẩu bảo vệ (Encrypted Archive) nhằm qua mặt bộ quét tự động và dụ người dùng tự giải nén.",
  "META-001":
    "Bản Fork có thay đổi đáng ngờ tập trung vào tệp cấu hình tự chạy, script cài đặt hoặc tệp mã hóa so với kho lưu trữ gốc.",
  "META-002":
    "Tín hiệu bổ trợ Metadata: tài khoản mới tạo hoặc kho mã nguồn lớn chỉ có 1 commit duy nhất (chỉ cộng điểm khi đi kèm dấu hiệu độc trong code).",
  "META-003":
    "Tín hiệu bổ trợ Metadata: chủ đề mồi nhử rủi ro cao (PoC CVE, crack, sniper-bot, airdrop — chỉ cộng điểm khi đi kèm dấu hiệu bất thường trong code).",
};

/**
 * Generate rich, context-aware Vietnamese explanation for any of the 28 RuleIds.
 */
export function generateVietnameseExplanation(
  finding: RawFinding,
  decodedResult?: DecodedPayloadResult | null
): string {
  const base = RULE_EXPLANATIONS_VI[finding.ruleId] ?? finding.aiDecode.reason;
  const parts: string[] = [`[${finding.ruleId} • ${finding.file}:${finding.line}] ${base}`];

  if (decodedResult) {
    const chain = decodedResult.layersApplied.join(" → ");
    parts.push(`Bộ giải mã tự động đã bóc tách (${chain}): "${decodedResult.decodedText.slice(0, 180)}".`);
    if (decodedResult.iocs.length > 0) {
      parts.push(`IOC phát hiện hậu giải mã: ${decodedResult.iocs.slice(0, 3).join(" | ")}.`);
    }
  }

  return parts.join(" ");
}
