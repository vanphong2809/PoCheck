# Kế Hoạch Triển Khai Hệ Thống PoCheck (Master Implementation Plan)

> **Tài liệu tham chiếu gốc:**
> - Bộ luật & Công thức chấm điểm: [`SCAN_RULES_SPEC.md`](./SCAN_RULES_SPEC.md)
> - Thiết kế giao diện chuẩn: Canvas **`PoCheck – Web App`** trên Subframe (Tông màu **Obsidian Dark `#0B0F19` / `#111827`**)

---

## 1. Tổng Quan Ngăn Xếp Công Nghệ & Kiến Trúc (Tech Stack & Architecture)

Để việc triển khai gọn nhẹ, chạy ngay bằng một lệnh duy nhất trên máy Mac của bạn (đã có sẵn **Node.js v22**), đồng thời đảm bảo an toàn tuyệt đối khi xử lý luồng dữ liệu mã độc trong RAM:

- **Framework hợp nhất (Frontend + Backend Engine):** **Next.js (App Router) + TypeScript**
  - Khởi chạy toàn bộ giao diện và API quét bằng 1 lệnh `npm run dev`, không gặp lỗi CORS, không cần bật 2 server riêng lẻ.
- **Giao diện (UI):** **Tailwind CSS + Lucide Icons (`lucide-react`)**
  - Bám sát 100% hệ màu **Obsidian Dark** (`#0B0F19`, `#111827`, `#161F30`, `#1F2937`, `#070A12`) và 4 màu cảnh báo (`#EF4444` Đỏ, `#F97316` Cam, `#EAB308` Vàng, `#10B981` Xanh).
- **Xử lý Zero-Clone trong RAM:** Node.js Web Streams + `zlib` + `tar-stream` / `fflate`
  - Đọc và giải nén gói `.tar.gz` / `.zip` của GitHub hoàn toàn trên bộ nhớ đệm (`Buffer` trong RAM), **không ghi bất kỳ tệp nào ra ổ cứng**, không gọi `git clone`.
- **Truyền tiến trình thời gian thực:** **Server-Sent Events (SSE) Streaming** qua `POST /api/scan`
  - Đẩy trực tiếp từng dòng log `[L1]`, `[L2]`, `[L3]`, `[DONE]` và phần trăm tiến độ ra màn hình Live Pipeline.
- **Kiến trúc Kép Lớp 3 (Dual-Engine Layer 3 — Bật/Tắt AI Linh Hoạt):**
  - **Khi BẬT AI (`aiEnabled = true`):** Sử dụng Official Google Gen AI SDK (**`@google/genai`**) + **`zod`** với cấu hình mặc định **Gemini Neon** (hỗ trợ tùy chỉnh model ID & kiểm tra danh sách model khả dụng), kết hợp bộ tiền giải mã tĩnh và ép kiểu JSON tuyệt đối bằng `responseSchema`.
  - **Khi TẮT AI (`aiEnabled = false`):** Tự động chuyển toàn bộ nhiệm vụ của AI sang **Bộ Thẩm Định & Giải Mã Thuần Code (`DeterministicCodeAdjudicator`)** chạy 100% bằng thuật toán Node.js/TypeScript (`0 token`, không cần API Key): tự giải mã đệ quy Base64/UTF-16LE/Hex/Zlib/CharCode/Unicode Stego, đối chiếu ma trận năng lực `README vs. Reality`, hạ bậc lệnh tĩnh an toàn và sinh báo cáo giải thích tiếng Việt đầy đủ.
- **Lưu trữ cấu hình & lịch sử quét:** **Local-First (`localStorage` / `IndexedDB`)**
  - Khóa `Gemini API Key`, `GitHub Token` và lịch sử các bản báo cáo nằm hoàn toàn trên trình duyệt máy cá nhân của bạn.
- **Kiểm thử chất lượng:** **Vitest** (kiểm thử tự động bộ luật True Positives & 0% False Positives).

### Cấu trúc thư mục mục tiêu

```text
PoCheck/
├── SCAN_RULES_SPEC.md              # Kim chỉ nam bộ luật phát hiện & chống bắt nhầm
├── IMPLEMENTATION_PLAN.md          # Lộ trình triển khai theo từng Session (tài liệu này)
├── package.json
├── src/
│   ├── types/
│   │   └── scan.ts                 # Toàn bộ Interfaces & Zod Schemas cho 3 lớp quét + UI
│   ├── config/
│   │   ├── allowlists.ts           # Danh sách trắng chống giả mạo (Husky, Prisma, SwiftLint, Top Packages...)
│   │   └── defaultRulesConfig.ts   # Cấu hình mặc định (Entropy = 5.8, Sensitive Webhooks, Model = Gemini Neon)
│   ├── engine/                     # LÕI QUÉT MÃ ĐỘC 3 LỚP (Độc lập với UI, dễ viết test & tái sử dụng cho CLI sau này)
│   │   ├── ingestion/
│   │   │   ├── githubTarball.ts    # Tải & giải nén luồng .tar.gz trên RAM (chống Zip Bomb, Tar Slip)
│   │   │   ├── archiveReader.ts    # Đọc tệp .zip / .tar.gz tải lên từ máy
│   │   │   └── githubMetadata.ts   # Lấy tuổi tài khoản, số commit, Stars & Fork Diff so với repo gốc
│   │   ├── layer1/
│   │   │   ├── ideTraps.ts         # IDE-001..006 (.vscode, Xcode .pbxproj, .csproj, .idea, .envrc)
│   │   │   ├── aiAgentTraps.ts     # AI-001..003 (.cursor/mcp.json, autoApprove, Prompt Injection trong CLAUDE.md/.cursorrules)
│   │   │   ├── lifecycleHooks.ts   # HOOK-001..005 (package.json, setup.py, .pth, build.rs, CMake, Docker)
│   │   │   └── binaryDetector.ts   # BIN-001..002 (Đọc Magic Bytes PE/ELF/Mach-O đội lốt ảnh/text, zip đặt mật khẩu)
│   │   ├── layer2/
│   │   │   ├── unicodeStego.ts     # OBF-001..003 (GlassWorm Variation Selectors, BiDi, >=100 khoảng trắng ngang)
│   │   │   ├── entropyAndSvg.ts    # OBF-005 (Shannon Entropy đã lọc Data URI/SRI/SVG path + quét SVG script)
│   │   │   ├── behaviorTriad.ts    # OBF-004 & EXFIL-001..005 (Tương quan Source → Transform → Sink đa ngôn ngữ)
│   │   │   └── dependencyAudit.ts  # DEP-001..003 (OSV.dev Batch API, Typosquatting Levenshtein, Lockfile Hijack)
│   │   ├── layer3/                     # KIẾN TRÚC KÉP LỚP 3 (Chạy mượt cả khi Bật AI lẫn Tắt AI)
│   │   │   ├── adjudicator.ts          # Bộ điều phối chung (chọn Gemini AI hoặc Code Engine theo cờ aiEnabled + auto-fallback)
│   │   │   ├── deterministicDecoder.ts # [Code thay AI] Giải mã tĩnh đa tầng Base64/UTF-16LE/Hex/Zlib/CharCode/Unicode + trích xuất IOC
│   │   │   ├── purposeMatcher.ts       # [Code thay AI] Phân loại README.md & đối chiếu ma trận mâu thuẫn "README vs. Reality"
│   │   │   ├── staticDeescalator.ts    # [Code thay AI] Hạ bậc lệnh hằng tĩnh (git --version, JWT...) & chống bắt nhầm
│   │   │   ├── explanationGenerator.ts # [Code thay AI] Sinh lời giải thích tiếng Việt giàu ngữ cảnh cho 28 mã Rule
│   │   │   ├── hotspotSlicer.ts        # [Chế độ AI] Cắt lát +/- 30 dòng quanh điểm nóng + thu gọn khoảng trắng (<= 18k tokens)
│   │   │   └── geminiAdjudicator.ts    # [Chế độ AI] Kết nối Gemini Neon, bọc <UNTRUSTED_REPO_DATA> & khóa Sàn điểm cứng
│   │   ├── scoring/
│   │   │   └── riskScorer.ts       # Khử trùng lặp, công thức giảm dần, Trần dự án sạch (<=20) & Sàn mã độc (>=85)
│   │   └── orchestrator.ts         # Điều phối luồng chạy Lớp 1 → Lớp 2 → Lớp 3 và phát sự kiện tiến trình
│   ├── app/
│   │   ├── page.tsx                # Ứng dụng Web App chính (điều phối trạng thái 4 khu vực giao diện)
│   │   └── api/
│   │       ├── scan/route.ts       # Endpoint SSE Streaming thực thi orchestrator và trả kết quả thời gian thực
│   │       └── models/route.ts     # Endpoint kiểm tra kết nối Gemini API Key & danh sách model
│   └── components/
│       ├── Navbar.tsx              # Thanh điều hướng nổi + chỉ báo trạng thái model Gemini Neon
│       ├── ScannerView.tsx         # Màn 1: Ô nhập URL/Branch, chọn chế độ 2/3 lớp, 3 thẻ Demo & Lịch sử quét
│       ├── LivePipelineView.tsx    # Màn 2: 3 thẻ Lớp 1-2-3 + Thanh tiến độ + Terminal stream thời gian thực
│       ├── ReportView/             # Màn 3 & 4: Banner kết luận, 4 thẻ KPI, Đối chiếu README vs Reality & 4 Sub-tabs
│       │   ├── FindingsSplitTab.tsx# Bộ lọc + Danh sách phát hiện + Code X-Ray (hiện ký tự ẩn) + Hộp giải mã Gemini
│       │   ├── FileTreeTab.tsx     # Cây thư mục & Điểm nổ Auto-run
│       │   ├── DependenciesTab.tsx # Bảng kết quả OSV.dev & Typosquatting
│       │   └── SandboxExportTab.tsx# Sinh lệnh Docker Sandbox theo ngôn ngữ repo + Xuất Markdown/JSON
│       └── SettingsView.tsx        # Màn 5: Cấu hình Gemini Neon, GitHub Token, bật/tắt luật, thanh trượt Entropy
└── tests/
    ├── truePositives.test.ts       # Bộ mẫu mã độc bắt buộc bắt trúng 100% (BeaverTail, GlassWorm, MCPoison...)
    └── zeroFalsePositives.test.ts  # Bộ mẫu dự án sạch phức tạp bắt buộc 0% bắt nhầm (UI Kit, CLI, JWT, Husky...)
```

---

## 2. Lộ Trình Triển Khai Chia Theo 7 Sessions

Mỗi **Session** được thiết kế vừa vặn để hoàn thành trọn vẹn trong một phiên làm việc, luôn có sản phẩm chạy được và kiểm chứng được ngay trước khi bước sang Session kế tiếp.

---

### SESSION 1: Khởi Tạo Dự Án, Hệ Thống Dữ Liệu Chuẩn & Khung Giao Diện Obsidian Dark

- **Mục tiêu:**
  Dựng nền móng Next.js + TypeScript + Tailwind CSS chuẩn chỉnh, định nghĩa toàn bộ cấu trúc dữ liệu (`types` & `zod` schemas) bám sát `SCAN_RULES_SPEC.md`, và lên hình khung giao diện **Obsidian Dark** chạy mượt trên trình duyệt.
- **Công việc thực hiện:**
  1. Khởi tạo dự án Next.js (TypeScript, Tailwind CSS, App Router) ngay tại thư mục `PoCheck` và cài đặt các gói cốt lõi (`lucide-react`, `zod`, `@google/genai`, `tar-stream`).
  2. Xây dựng `src/types/scan.ts` và `src/config/defaultRulesConfig.ts`: định nghĩa rõ 28 mã `RuleId`, 4 cấp độ rủi ro (`low`/`clean`, `medium`, `high`, `critical`), cờ cấu hình **`aiEnabled: boolean`** (`"gemini-ai"` | `"deterministic-code"`), cấu trúc `Finding`, `CodeLine`, `ScanSettings` và `ScanReport`.
  3. Xây dựng `Navbar.tsx`, `ScannerView.tsx`, `LivePipelineView.tsx`, khung `ReportView` và `SettingsView.tsx` theo đúng thiết kế Obsidian Dark, tích hợp đồng bộ **Công tắc Bật/Tắt Model AI** tại 3 điểm:
     - **Tab `Cấu hình & Luật`:** Công tắc tổng *"Sử dụng Model AI thẩm định Lớp 3"* (khi tắt sẽ chuyển sang chế độ *Thuần Code — Không cần API Key*).
     - **Trang chủ `Quét Repo`:** Nút chọn nhanh dưới thanh URL đồng bộ 2 chiều với công tắc tổng (`Quét Thuần Code (AI: Tắt)` ↔ `Quét Sâu + Gemini AI`).
     - **Thanh `Navbar` & Màn `Báo cáo`:** Badge góc phải tự động cập nhật (`🟢 Gemini Neon` hoặc `🔵 AI: Tắt • Code Engine`), các thẻ phân tích trên báo cáo hiển thị đúng nguồn xử lý mà không bị trống bất kỳ mục nào.
  4. Cài đặt cơ chế lưu/đọc `Settings` và `Lịch sử quét` vào `localStorage`, kèm 3 bộ dữ liệu Demo chuẩn (hiển thị thử được cả ở trạng thái Bật AI và Tắt AI).
- **Kết quả đạt được (Definition of Done):**
  - Chạy `npm run dev` mở `http://localhost:3000` lên giao diện Obsidian Dark hoàn chỉnh, không lỗi TypeScript hay giao diện.
  - Chuyển đổi mượt giữa các màn hình, bấm thử 3 thẻ Demo xem được báo cáo mẫu, chỉnh và lưu được cấu hình ở tab `Cấu hình & Luật`.
- **Tiếp theo làm gì:**
  Bước sang **Session 2** để thay dữ liệu giả bằng luồng tải repo thật vào RAM (Zero-Clone) và bộ quét Lớp 1.

---

### SESSION 2: Lõi Zero-Clone RAM Ingestion & Quét Lớp 1 (IDE, AI Agent/MCP, Hooks & Binary)

- **Mục tiêu:**
  Đọc trực tiếp bất kỳ repo GitHub nào qua luồng nén trên RAM mà không cần `git clone`, đồng thời bắt gọn toàn bộ "điểm nổ tự chạy" ở Lớp 1 mà không bắt nhầm các công cụ build hợp lệ.
- **Công việc thực hiện:**
  1. Viết `githubMetadata.ts`: Phân tích URL GitHub (hỗ trợ nhiều dạng link URL, nhánh, commit), gọi GitHub API lấy tuổi tài khoản, số commit, trạng thái Fork và gọi **Compare API** lấy danh sách file thay đổi nếu là bản Fork (`META-001..003`).
  2. Viết `githubTarball.ts`: Tải luồng `.tar.gz` vào bộ nhớ RAM bằng `tar-stream`, cài đặt bộ bảo vệ chống `Zip Bomb` (giới hạn tổng `150 MB`, tối đa `5 MB`/file code), chặn `Tar Slip` (`../`), phân loại ngôn ngữ và kiểm tra **Magic Bytes** phát hiện file thực thi `.exe`/ELF/Mach-O đội lốt ảnh/văn bản (`BIN-001..002`).
  3. Viết `ideTraps.ts` (`IDE-001..006`): Quét `.vscode/tasks.json` (`folderOpen`), `.vscode/settings.json`, `.vscode/extensions.json`, Xcode `project.pbxproj` (`PBXShellScriptBuildPhase`), Visual Studio `.csproj`/`.vcxproj` (`PreBuildEvent`), `.idea/` và `.envrc`.
  4. Viết `aiAgentTraps.ts` (`AI-001..003`): Quét `.cursor/mcp.json`, `.vscode/mcp.json`, `.mcp.json`, `.claude/settings.json` (`autoApprove` & hooks) và quét Prompt Injection ẩn trong `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`, `README.md`.
  5. Viết `lifecycleHooks.ts` (`HOOK-001..005`) kèm `allowlists.ts`: Quét `package.json` (`preinstall`/`postinstall`), `setup.py` & `*.pth`, `build.rs`, `//go:generate`, `CMakeLists.txt`, `Dockerfile` & `docker-compose.yml` — đối chiếu chặt với danh sách miễn trừ an toàn (`husky`, `prisma generate`, `patch-package`, `prost_build`, `SwiftLint`...).
- **Kết quả đạt được (Definition of Done):**
  - Nhập một link GitHub thật -> Hệ thống tải và lập danh mục toàn bộ cây thư mục + điểm nổ hoàn toàn trong RAM chỉ trong `< 1.5 giây`, ổ cứng không sinh ra bất kỳ file tạm nào của repo đó.
  - Bắt chính xác `.vscode/tasks.json` `folderOpen`, `.cursor/mcp.json` độc hại, binary giả danh `.png`, và chấm `0 điểm` cho `husky` hay `SwiftLint` hợp lệ.
- **Tiếp theo làm gì:**
  Bước sang **Session 3** để xây dựng bộ quét sâu bên trong nội dung code đa ngôn ngữ (Lớp 2).

---

### SESSION 3: Engine Quét Lớp 2 — Giấu Mã Tàng Hình, Entropy & Tam Giác Hành Vi

- **Mục tiêu:**
  Phát hiện các thủ thuật che giấu mã độc tinh vi nhất hiện nay (*GlassWorm Unicode*, *Off-screen Whitespace*, *SVG Stego*, *Multi-stage Obfuscation*) và hành vi đánh cắp dữ liệu theo mô hình **Tam giác Hành vi (`Source → Transform → Sink`)** để không bắt nhầm code sạch.
- **Công việc thực hiện:**
  1. Viết `unicodeStego.ts` (`OBF-001..003`):
     - Bắt cụm **Unicode Variation Selectors** (`U+FE00–FE0F`, `U+E0100–E01EF`) và Unicode Tags (miễn trừ đúng 1 selector đứng ngay sau Emoji hợp lệ).
     - Bắt ký tự điều khiển hai chiều **Trojan Source BiDi** và tên biến pha trộn chữ Cyrillic/Greek đồng hình.
     - Bắt dòng chứa `>= 100` khoảng trắng hoặc `>= 25` tab đẩy mã thực thi sang tít bên phải màn hình, đồng thời đánh dấu metadata tọa độ cột để UI hiển thị thẻ X-Ray.
  2. Viết `entropyAndSvg.ts` (`OBF-005`):
     - Bộ tiền lọc loại bỏ Data URI (`data:image/...`, `data:font/...`), mã băm `sha512-`, khóa `PUBLIC KEY` và tọa độ số `<path d="M...">` trước khi tính **Shannon Entropy** trên các token dài `>= 80` ký tự (ngưỡng tùy chỉnh từ Settings, mặc định `5.8`).
     - Quét tệp `.svg` tìm `<script>`, `onload`/`onerror` hoặc khối payload ẩn; kiểm tra `.min.js` có gọi trái phép API hệ thống Node.js hay không.
  3. Viết `behaviorTriad.ts` (`OBF-004` & `EXFIL-001..005`):
     - Xây dựng bộ phân tích tương quan trong tệp và liên tệp cho JS/TS, Python, Rust, Go, Shell, PowerShell: kết nối **Nguồn nhạy cảm** (`~/.ssh`, `~/.aws`, Keychain, SQLite `Login Data`/`Cookies` trình duyệt, thư mục ví MetaMask/Phantom/Solana, dump toàn bộ `process.env`) + **Biến đổi/Giải mã** (`base64`, `zlib`, `marshal`, `atob`, `fromCharCode`, `codePointAt`) + **Đích nguy hiểm** (`eval`/`exec`/`Function`, Discord/Telegram Webhook hardcoded, IP trần cổng lạ `:1224`, Reverse Shell, `LaunchAgents` persistence).
- **Kết quả đạt được (Definition of Done):**
  - Bắt trọn vẹn mẫu *BeaverTail*, *GlassWorm*, *340-Space `setup.py`* và Reverse Shell.
  - Không báo nhầm trên code giải mã JWT (`JSON.parse(Buffer.from(...))`), đọc biến lẻ `process.env.DATABASE_URL`, gọi `execSync("git --version")` hay dự án chứa nhiều ảnh Base64/SVG/Emoji.
- **Tiếp theo làm gì:**
  Bước sang **Session 4** để hoàn thiện kiểm tra thư viện qua OSV.dev, bắt Typosquatting/Lockfile Hijack và lắp công thức tính điểm `0–100`.

---

### SESSION 4: Thư Viện (OSV.dev), Bộ Giải Mã/Thẩm Định Lớp 3 Thuần Code (AI Off) & Chấm Điểm

- **Mục tiêu:**
  Hoàn thiện kiểm tra chuỗi cung ứng thư viện, xây dựng **4 module code thay thế tương đương cho AI khi người dùng tắt AI (`aiEnabled = false`)**, và lắp công thức chấm điểm `0–100` để hệ thống chạy độc lập 100% không cần API Key.
- **Công việc thực hiện:**
  1. Tích hợp `dependencyAudit.ts` (`DEP-001..003`): Trích xuất thư viện đa ngôn ngữ (`package.json` + lockfiles, `requirements.txt`, `pyproject.toml`, `Cargo.toml`, `go.mod`), gọi `https://api.osv.dev/v1/querybatch` (tách gói độc `MAL-*` với CVE cũ), bắt Typosquatting (`axois`, `lodash-utlis`...) và Lockfile Tarball Hijack.
  2. Xây dựng **Bộ Thẩm Định & Giải Mã Lớp 3 Thuần Code** (đảm nhiệm trọn vẹn vai trò của AI khi `aiEnabled = false`):
     - `deterministicDecoder.ts`: Tự động giải mã đệ quy 4 tầng (Base64 UTF-8/UTF-16LE, Hex, URL-encode, tự nhận diện header nén `zlib`/`gzip` bung thẳng code ẩn, `String.fromCharCode`, và giải mã chuỗi ẩn *GlassWorm* Variation Selectors), sau đó quét lại IOC (URL, Webhook, IP, `~/.ssh`) trên văn bản vừa giải mã.
     - `purposeMatcher.ts`: Trích xuất mô tả từ `README.md` + manifest, phân loại dự án vào 6 nhóm năng lực và đối chiếu qua **Ma trận Mâu thuẫn Hành vi** để tạo báo cáo `Mục đích công bố (README)` vs `Hành vi thực tế` hoàn toàn bằng code.
     - `staticDeescalator.ts` & `explanationGenerator.ts`: Tự động hạ bậc các lệnh hằng tĩnh an toàn (`git --version`, `tsc`, giải mã Base64 vào `JSON.parse`...) chống bắt nhầm, đồng thời sinh lời giải thích tiếng Việt chi tiết cho toàn bộ 28 mã Rule.
  3. Viết `riskScorer.ts`: Khử trùng lặp theo `RuleId`, tính tổng hợp giảm dần ($w_1 + 0.35 w_2 + 0.20 w_3 + \dots$), áp dụng **Trần dự án sạch (`Max = 20`)** và **Sàn cứng mã độc (`Min = 85`)**, phân hạng Cấp 1 Xanh → Cấp 4 Đỏ.
- **Kết quả đạt được (Definition of Done):**
  - Khi **Disable AI trên giao diện**, PoCheck vẫn quét trọn vẹn 3 lớp trên repo GitHub thật: tự bóc tách được URL Discord ẩn trong Base64/Zlib, tự chỉ ra mâu thuẫn với `README.md`, hiển thị đầy đủ lời giải thích tiếng Việt và chấm điểm chuẩn xác không cộng dồn oan.
- **Tiếp theo làm gì:**
  Bước sang **Session 5** để gắn thêm động cơ **Gemini Neon** (khi người dùng Enable AI) và luồng streaming tiến trình SSE thời gian thực cho cả hai chế độ.

---

### SESSION 5: Động Cơ AI Gemini Neon (Khi Enable AI), Bộ Điều Phối Kép & Streaming SSE

- **Mục tiêu:**
  Khi người dùng **Enable AI**, kết hợp kết quả tiền giải mã của Session 4 với khả năng suy luận ngữ cảnh sâu của **Gemini Neon**; đồng thời hoàn thiện bộ điều phối chuyển mạch mượt giữa AI ↔ Code và truyền trực tiếp nhật ký quét qua SSE.
- **Công việc thực hiện:**
  1. Viết `hotspotSlicer.ts`: Gom `README.md`, cây thư mục rút gọn, tối đa 8 lát cắt điểm nóng (`+/- 30 dòng`, thu gọn khoảng trắng dài giữ phần đuôi code) **kèm kết quả tiền giải mã của `deterministicDecoder`** trong giới hạn `< 18.000 tokens`.
  2. Viết `geminiAdjudicator.ts` dùng `@google/genai`:
     - Preset mặc định **Gemini Neon** (hỗ trợ chọn model / custom model ID + API `/api/models` kiểm tra Key).
     - Bọc dữ liệu trong `<UNTRUSTED_REPO_DATA>` chống Prompt Injection, ép đầu ra khớp cùng hợp đồng JSON `Layer3AdjudicationResult` bằng Zod `responseSchema`, và khóa **Sàn điểm cứng (Hard Floor)**.
  3. Viết `adjudicator.ts` (Dispatcher) + `orchestrator.ts` + SSE Route `POST /api/scan`:
     - Nếu `aiEnabled = false`: Chạy thẳng **Deterministic Code Adjudicator** (Session 4).
     - Nếu `aiEnabled = true`: Chạy **Gemini Neon Adjudicator**; nếu thiếu API Key, hết quota hoặc lỗi mạng thì tự động fallback êm ái về **Deterministic Code Adjudicator** kèm cảnh báo rõ ràng để phiên quét luôn thành công 100%.
     - Truyền trực tiếp sự kiện Lớp 1 → Lớp 2 → Lớp 3 (hiển thị rõ trên Terminal đang chạy `[L3-CODE]` hay `[L3-GEMINI]`) theo thời gian thực.
- **Kết quả đạt được (Definition of Done):**
  - Gạt công tắc **Bật AI** hay **Tắt AI** trên giao diện đều chạy mượt từ đầu đến cuối với thanh tiến trình & cửa sổ Terminal trực tiếp, báo cáo đầu ra đồng nhất, sắc nét ở cả hai chế độ.
- **Tiếp theo làm gì:**
  Bước sang **Session 6** để hoàn thiện toàn bộ tính năng tương tác nâng cao trên Dashboard Báo cáo (Code X-Ray, tải file `.zip` local, sinh lệnh Docker Sandbox động & Xuất báo cáo).

---

### SESSION 6: Hoàn Thiện Code X-Ray, Tải Tệp Nén Local, Docker Sandbox Động & Xuất Báo Cáo

- **Mục tiêu:**
  Hoàn thiện trải nghiệm người dùng trên cả 4 Sub-Tabs của màn hình Báo cáo để công cụ thực sự hữu ích trong công việc hàng ngày.
- **Công việc thực hiện:**
  1. Nâng cấp **Code X-Ray Inspector** (`FindingsSplitTab.tsx`):
     - Bộ lọc kép tức thì theo `Mức độ (Critical/High/Medium/Low)` và `Lớp phát hiện (Lớp 1/2/3)`.
     - Tự động làm nổi bật (highlight badge màu vàng/đỏ) các ký tự Unicode tàng hình (`[U+FE0F × 48]`) và khoảng trắng đẩy dòng (`[··· 340 DẤU CÁCH ẨN ···]`) ngay trên dòng code để mắt thường nhìn thấy rõ thủ thuật giấu mã.
  2. Bổ sung tính năng **Quét tệp nén Local (`.zip` / `.tar.gz`)** ngay trên `ScannerView.tsx` (dành cho các bộ mã nguồn tải từ nguồn khác ngoài GitHub hoặc repo private đã tải zip về máy mà chưa dám giải nén).
  3. Hoàn thiện `SandboxExportTab.tsx`:
     - Tự động nhận diện ngôn ngữ chính của repo để sinh câu lệnh **Docker Sandbox cô lập** sát thực tế (`node:22-alpine`, `python:3.12-slim`, `rust:1-alpine`, `golang:1.23-alpine`) kèm đầy đủ cờ khóa mạng `--network none`, `--read-only`, `--cap-drop=ALL`, giới hạn RAM/CPU và tự gỡ `.vscode/tasks.json`.
     - Xuất báo cáo chuẩn sang **Markdown** (copy 1 chạm để dán vào GitHub/Slack) và tải tệp **JSON** đầy đủ.
- **Kết quả đạt được (Definition of Done):**
  - Toàn bộ nút bấm, bộ lọc, 4 sub-tabs, chế độ soi ký tự ẩn X-Ray, quét URL GitHub + quét file `.zip`, sinh lệnh Docker Sandbox và xuất Markdown/JSON đều hoạt động trơn tru trên dữ liệu thật.
- **Tiếp theo làm gì:**
  Bước sang **Session 7** để chạy bộ kiểm thử đối chứng 2 chiều đảm bảo độ tin cậy tuyệt đối (100% bắt trúng mẫu độc, 0% bắt nhầm mẫu sạch).

---

### SESSION 7: Kiểm Thử Đối Chứng Chống Bắt Nhầm (Benchmark Suite) & Hoàn Thiện Sản Phẩm

- **Mục tiêu:**
  Kiểm chứng bằng bộ test tự động rằng toàn bộ hệ thống tuân thủ 100% các tiêu chuẩn khắt khe trong Mục 6 của [`SCAN_RULES_SPEC.md`](./SCAN_RULES_SPEC.md), tinh chỉnh các ngưỡng điểm và đóng gói tài liệu sử dụng.
- **Công việc thực hiện:**
  1. Viết `tests/truePositives.test.ts` (chạy lặp qua **cả 2 chế độ `aiEnabled: false` và `aiEnabled: true`**): Kiểm tra 5 kịch bản tấn công thực tế (*Contagious Interview `.vscode` + Discord Exfil*, *GlassWorm Variation Selectors*, *340-Space `setup.py`*, *MCPoison `.cursor/mcp.json` & Prompt Injection*, *Fork Diff Obfuscation + Lockfile Tarball Hijack*) -> Bắt buộc 100% đạt ngưỡng điểm `HIGH` / `CRITICAL` và bóc tách đúng chuỗi payload ẩn ngay cả khi tắt AI.
  2. Viết `tests/zeroFalsePositives.test.ts` (**cả khi `aiEnabled: false` lẫn `aiEnabled: true`**): Kiểm tra 4 kịch bản dự án sạch phức tạp (*Frontend UI Kit chứa SVG + ảnh Base64 + Emoji + `sha512` lockfile + `husky`*, *Backend/CLI dùng JWT Base64 + `dotenv` + `execSync("git --version")`*, *Rust `prost_build` + Python `setup.py` tĩnh + Xcode `SwiftLint`*, *Discord Bot chính danh dùng `process.env.DISCORD_TOKEN`*) -> Bắt buộc 100% đạt **Cấp 1 • CLEAN (`<= 20/100`)**.
  3. Kiểm tra các tình huống biên (repo rỗng, repo > 150MB, GitHub API hết rate-limit khi chưa nhập token, tắt/bật công tắc AI liên tục, hoặc bật AI nhưng thiếu/sai Gemini API Key tự động fallback mượt về bộ giải mã Thuần Code).
  4. Kiểm tra `npm run build` sạch lỗi hoàn toàn và viết tệp `README.md` hướng dẫn cài đặt & sử dụng ngắn gọn.
- **Kết quả đạt được (Definition of Done):**
  - 100% bài test `vitest` xanh, `npm run build` thành công không cảnh báo lỗi.
  - Ứng dụng **PoCheck** hoàn thiện trọn vẹn, sẵn sàng đồng hành cùng bạn để soi chiếu mọi repository GitHub trước khi clone!

---

## 3. Cách Thức Phối Hợp Thực Thi Giữa Chúng Ta

Để giữ chất lượng code sạch, chắc chắn và dễ kiểm soát nhất:
1. Chúng ta sẽ đi tuần tự từng phiên từ **Session 1 → Session 7**.
2. Ở đầu mỗi phiên, bạn chỉ cần nhắn ngắn gọn (ví dụ: *"Bắt đầu Session 1 nhé"*).
3. Kết thúc mỗi phiên, mình sẽ tự động chạy kiểm tra lỗi build/test và tóm tắt nhanh những gì đã hoàn thành để bạn trải nghiệm thực tế ngay trên trình duyệt trước khi qua phiên tiếp theo.
