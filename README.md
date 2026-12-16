# PoCheck — Zero-Clone GitHub Malware Auditor

**PoCheck** là ứng dụng web kiểm tra mã độc đa ngôn ngữ dành cho các kho lưu trữ GitHub và tệp nén cục bộ (`.zip`, `.tar.gz`, `.tgz`) **trước khi `git clone` hay giải nén về máy**. Toàn bộ mã nguồn được tải trực tiếp vào RAM (0 byte ghi ra ổ cứng, tuyệt đối không thực thi code) và phân loại rủi ro theo **4 thang độ nguy hiểm** từ `Cấp 1 • CLEAN` đến `Cấp 4 • CRITICAL`.

---

## Tính năng nổi bật

- **Zero-Clone In-RAM Streaming:** Tải gói `.tar.gz` từ GitHub API hoặc tệp nén `.zip`/`.tar.gz` cục bộ trực tiếp trên bộ nhớ RAM, bảo vệ chống `Zip Bomb` (`150 MB` trần RAM), `Tar Slip` / `Zip Slip` (`../`) và bỏ qua symlink.
- **Kiến trúc quét 3 Lớp — 28 Rule chuyên sâu** (chi tiết tại [SCAN_RULES_SPEC.md](./SCAN_RULES_SPEC.md)):
  - **Lớp 1 (Điểm nổ tự chạy & Metadata):** `.vscode/tasks.json` (`folderOpen`), `.cursor/mcp.json` (MCPoison), `CLAUDE.md`/`README.md` Prompt Injection, `postinstall`/`setup.py`/`build.rs`/`go:generate`/`Dockerfile`, Magic Bytes phát hiện binary giả dạng ảnh/text, tệp nén đặt mật khẩu và GitHub Fork Diff.
  - **Lớp 2 (Quét tĩnh & Chuỗi cung ứng):** GlassWorm Unicode Variation Selectors, Trojan Source BiDi/Homoglyph, Off-Screen Whitespace padding, Shannon Entropy có tiền lọc chống bắt nhầm, SVG `<script>` Stego, Tam giác hành vi (`Source → Transform → Sink`) đa ngôn ngữ và OSV.dev Batch API (`MAL-*` vs CVE), Typosquatting & Lockfile Tarball Hijack.
  - **Lớp 3 Kép (Bật AI ↔ Tắt AI linh hoạt):**
    - **Khi BẬT AI (`aiEnabled = true`):** Sử dụng **Gemini Neon** (`@google/genai`, hỗ trợ chọn model / custom model ID) với chiến lược Hotspot Slicing (`< 18.000 tokens`), khung chống Prompt Injection `<UNTRUSTED_REPO_DATA>`, khóa sàn cứng (Hard Floor) và tự động fallback êm ái về Thuần Code khi thiếu Key/hết quota.
    - **Khi TẮT AI (`aiEnabled = false`):** Chạy 100% bằng **Deterministic Code Engine** (0 token, offline): tự giải mã đệ quy 4 tầng (Base64 UTF-8/UTF-16LE, Zlib/Gzip, Hex, `fromCharCode`, GlassWorm Unicode), đối chiếu ma trận `README vs. Reality`, hạ bậc lệnh hằng tĩnh an toàn và sinh lời giải thích tiếng Việt đầy đủ.
- **Chấm điểm phi tuyến tính (0–100):** Khử trùng lặp theo `RuleId`, tổng hợp giảm dần chống cộng dồn oan, Trần bảo vệ dự án sạch (`Max = 20`) và Sàn cứng mã độc (`Min = 85`).
- **Code X-Ray Inspector & Docker Sandbox:** Highlight trực tiếp ký tự Unicode ẩn (`[U+FE01 × 48]`), BiDi (`[BiDi U+202E]`) và khoảng trắng đẩy dòng (`[··· 340 DẤU CÁCH ẨN ···]`); tự động sinh lệnh **Docker Sandbox cô lập** (`--network none --read-only --cap-drop=ALL`) theo ngôn ngữ chính và xuất báo cáo Markdown / JSON.

---

## Cài đặt & Chạy ứng dụng

### Yêu cầu môi trường
- **Node.js** `>= 20.x` (khuyên dùng `22.x`) và **npm** `>= 10.x`.

### Khởi chạy phát triển (Development)
```bash
npm install
npm run dev
```
Mở trình duyệt tại [http://localhost:3000](http://localhost:3000).

### Cấu hình tùy chọn (`.env.local` hoặc nhập trực tiếp trên giao diện `Cấu hình AI & Rules`)
- `GEMINI_API_KEY`: Khóa Google Gemini API cho chế độ Lớp 3 AI (không bắt buộc — nếu không nhập hoặc tắt công tắc AI, PoCheck tự động chạy đầy đủ bằng **Deterministic Code Engine**).
- `GITHUB_TOKEN`: GitHub Personal Access Token giúp nâng rate limit từ 60 lên 5.000 lượt/giờ và hỗ trợ quét repo private.

---

## Kiểm thử & Build Production

```bash
# Chạy toàn bộ bộ kiểm thử (Unit Tests + Mandatory True Positives & Zero False Positives Benchmark)
npm test

# Kiểm tra kiểu TypeScript
npx tsc --noEmit

# Build bản Production
npm run build
npm start
```

---

## Cấu trúc thư mục chính

```text
src/
├── app/
│   ├── page.tsx                  # Dashboard chính (Scanner, Live SSE Pipeline, Report, Settings)
│   └── api/
│       ├── scan/route.ts         # POST SSE: Quét GitHub Repo trực tiếp trong RAM
│       ├── scan-archive/route.ts # POST SSE: Quét tệp nén .zip / .tar.gz cục bộ trong RAM
│       └── models/route.ts       # POST: Xác thực Gemini API Key & danh sách model
├── components/                   # Giao diện Obsidian Dark (Navbar, ScannerView, LivePipelineView, ReportView, SettingsView)
├── config/                       # defaultRulesConfig.ts & allowlists.ts
└── engine/
    ├── ingestion/                # githubMetadata.ts, githubTarball.ts, archiveReader.ts
    ├── layer1/                   # ideTraps.ts, aiAgentTraps.ts, lifecycleHooks.ts, binaryDetector.ts
    ├── layer2/                   # unicodeStego.ts, entropyAndSvg.ts, behaviorTriad.ts, dependencyAudit.ts
    ├── layer3/                   # deterministicDecoder/PurposeMatcher/Deescalator, hotspotSlicer, geminiAdjudicator, adjudicator
    ├── scoring/                  # riskScorer.ts (Non-linear scoring + Ceiling/Floor Gates)
    └── orchestrator.ts           # Pipeline điều phối 3 lớp & sinh lệnh Docker Sandbox
tests/                            # Bộ test theo từng Session & Benchmark hai chiều (True Positives + Zero False Positives)
```
