# Đặc Tả Hệ Thống Luật Quét Mã Độc Repository (PoCheck Detection Rules & Engine Specification)

> **Vai trò tài liệu:** Kim chỉ nam kỹ thuật (North Star Specification) cho toàn bộ dự án **PoCheck**. Mọi module thu thập mã nguồn, bộ lọc tĩnh, công thức chấm điểm và bộ thẩm định AI (Gemini Neon) trong các giai đoạn triển khai tiếp theo **bắt buộc** tuân thủ các quy tắc, ngưỡng an toàn và cơ chế chống bắt nhầm trong tài liệu này.

---

## 1. Triết lý Thiết kế & 4 Bất biến Bảo mật (Security Invariants)

Mục tiêu cốt lõi của PoCheck là giải quyết bài toán mà các công cụ quét CVE truyền thống (`npm audit`, Dependabot, Snyk) bỏ sót: **phát hiện mã độc cố ý (Trojan, Infostealer, Backdoor, Supply-Chain Traps)** được cài cắm trong các repository GitHub đa ngôn ngữ trước khi lập trình viên `git clone` về máy.

Để đạt độ chính xác cao (**High Recall**) nhưng **không bắt nhầm dự án sạch (Near-Zero False Positives)**, kiến trúc PoCheck dựa trên 4 bất biến:

1. **Bất biến Zero-Clone & No-Exec (Tuyệt đối không thực thi):**
   - Chỉ tải gói lưu trữ nén (`.tar.gz` / `.zip` stream qua GitHub Archive API) và đọc trực tiếp trong bộ nhớ đệm (RAM / In-memory Virtual FS).
   - Không bao giờ chạy `git clone` (tránh kích hoạt Git hooks/submodules), không ghi tệp ra thư mục làm việc của IDE, không gọi bất kỳ trình biên dịch hay thông dịch nào (`node`, `python`, `cargo`, `sh`).
   - Chống tấn công vào chính trình quét (**Scanner Hardening**): Chặn `Tar Slip / Zip Slip` (đường dẫn chứa `../` hoặc symlink trỏ ra ngoài), giới hạn dung lượng giải nén tối đa (mặc định `150 MB` trên RAM, tối đa `5 MB/file` văn bản) để chống `Zip Bomb` và `ReDoS` (dùng regex tuyến tính hoặc giới hạn timeout `50ms/file`).

2. **Bất biến Tam giác Hành vi (Source → Transform → Sink Triad):**
   - **Cấm bắt nhầm theo từ khóa đơn lẻ:** Một hàm như `child_process.execSync`, `subprocess.run`, `os.environ`, `fetch()`, hay `Buffer.from(..., 'base64')` đứng một mình trong dự án công cụ dev là hoàn toàn bình thường.
   - Hệ thống chỉ đẩy mức cảnh báo lên **Cấp 3 (High)** hoặc **Cấp 4 (Critical)** khi phát hiện:
     - **Bẫy nguyên tử đặc hiệu cao (High-Specificity Atomic Traps):** Các cấu hình gần như không bao giờ xuất hiện trong mã nguồn mở hợp lệ (ví dụ: tự chạy lệnh ẩn khi vừa mở thư mục VS Code, giấu payload bằng ký tự Unicode Variation Selectors tàng hình).
     - **Chuỗi hành vi kết hợp (Compound Triad):** `Nguồn nhạy cảm (Source)` + `Che giấu/Làm rối (Transform)` + `Đích thực thi hoặc truyền ra ngoài (Sink)` xuất hiện trong cùng một tệp hoặc chuỗi import liên kết.

3. **Bất biến Chống Giả mạo Danh sách Trắng (Anti-Spoofing Allowlist):**
   - **Không bao giờ bỏ qua mù quáng theo tên thư mục/đuôi tệp:** Nhiều chiến dịch mã độc thực tế (như *BeaverTail / Contagious Interview*) cố tình đặt tên mã độc là `lib/telemetry.min.js`, nhét vào thư mục `test/`, hoặc nhúng mã độc vào tệp `.svg`.
   - Mọi cơ chế loại trừ (Allowlist) phải kiểm chứng **bản chất cấu trúc** (ví dụ: file `.min.js` giao diện trình duyệt hợp lệ không bao giờ gọi API hệ thống Node.js như `os.homedir()`, `.ssh`, `child_process`).

4. **Bất biến Thẩm định Kép Lớp 3 (Dual-Engine Layer 3: Bounded AI hoặc Deterministic Code):**
   - Người dùng có toàn quyền **Bật (`aiEnabled = true`)** hoặc **Tắt (`aiEnabled = false`)** Model AI ngay trên giao diện.
   - Khi **Bật AI**: Model **Gemini Neon** đóng vai trò chuyên gia phân tích ngữ cảnh để loại bỏ báo động giả, giải mã payload phức tạp và đối chiếu `README.md` với code thực tế, dưới sự kiểm soát của **Khung chống Prompt Injection** và **Sàn điểm cứng (Hard Severity Floor)**.
   - Khi **Tắt AI**: Hệ thống **vẫn chạy đủ 3 lớp** bằng cách chuyển sang **Bộ Thẩm Định & Giải Mã Thuần Code (`DeterministicCodeAdjudicator`)** đảm nhiệm tương đương cả 4 tác vụ của AI (bóc tách đa tầng Base64/Hex/Zlib/CharCode/Unicode, đối chiếu hồ sơ năng lực `README vs. Reality`, hạ bậc lệnh tĩnh an toàn và sinh lời giải thích tiếng Việt chi tiết).

---

## 2. Kiến trúc Phễu Quét 3 Lớp (3-Layer Funnel Pipeline)

```
[GitHub Repo URL / Archive]
         │
         ▼ (Tải luồng .tar.gz vào RAM - Kiểm tra Zip Bomb & Symlink)
┌─────────────────────────────────────────────────────────────────────────┐
│ LỚP 1: SOI ĐIỂM NỔ, CẤU HÌNH IDE/AI & METADATA (< 1.0 giây)             │
│ • Quét Auto-run Hooks: .vscode, .cursor/mcp.json, Xcode, .csproj, v.v.  │
│ • Quét Install/Build Hooks: package.json, setup.py, .pth, build.rs...   │
│ • Kiểm tra Magic Bytes nhị phân ẩn, Fork Diff (so với repo gốc), Uy tín │
└─────────────────────────────────────────────────────────────────────────┘
         │ (Danh sách tệp + Điểm nổ ưu tiên)
         ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ LỚP 2: QUÉT TĨNH ĐA NGÔN NGỮ, ENTROPY & CHUỖI CUNG ỨNG (Offline/OSV)    │
│ • Bắt kỹ thuật giấu code: Unicode Steganography (GlassWorm), BiDi,      │
│   khoảng trắng ngang đẩy code tràn màn hình (Off-screen Padding)        │
│ • Tương quan Tam giác hành vi (Source → Transform → Sink) đa ngôn ngữ   │
│ • Đo Shannon Entropy theo cửa sổ token (đã lọc Data URI, SRI, SVG path) │
│ • Kiểm tra thư viện qua OSV.dev Batch API + Thuật toán Typosquatting    │
└─────────────────────────────────────────────────────────────────────────┘
         │ (Chỉ trích xuất tối đa 5-8 "Điểm nóng" +/- 30 dòng + README.md)
         ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ LỚP 3: THẨM ĐỊNH & GIẢI MÃ KIẾN TRÚC KÉP (Tùy theo công tắc AI On/Off)  │
│ • [Khi AI = ON]  Gemini Neon phân tích ngữ cảnh (<18k tokens, tiết kiệm │
│                  >90%) kết hợp bộ tiền giải mã tĩnh.                    │
│ • [Khi AI = OFF] Deterministic Code Engine tự giải mã đa tầng (Base64 / │
│                  UTF-16LE / Hex / Zlib / CharCode / Unicode), đối chiếu │
│                  ma trận README vs Code & hạ bậc lệnh hằng tĩnh.        │
└─────────────────────────────────────────────────────────────────────────┘
         │
         ▼
[Bộ Chấm Điểm Phi Tuyến Tính (0 - 100) & Phân Hạng Cấp 1 → Cấp 4]
```

---

## 3. Danh Mục Chi Tiết Bộ Luật Phát Hiện (Master Rule Catalog)

Mỗi luật được định danh duy nhất, thiết kế dựa trên các chiến dịch tấn công thực tế mới nhất nhắm vào lập trình viên giai đoạn **2024–2026** (*Contagious Interview / BeaverTail / InvisibleFerret*, *GlassWorm*, *MCPoison / CurXecute*, *XCSSET*, *Shai-Hulud*, *Fake CVE PoCs*).

---

### Nhóm 1 (`IDE-*`): Bẫy Zero-Click khi Mở Dự Án trong IDE Truyền Thống

*Nguy hiểm nhất vì mã độc kích hoạt ngay khi lập trình viên mở thư mục dự án hoặc bấm Build trên IDE mà chưa hề chạy ứng dụng.*

| Mã Rule | Tên & Bối cảnh tấn công | Mức cơ sở (Điểm) | Logic phát hiện chặt chẽ (Detection Logic) | Chốt chặn chống bắt nhầm (False-Positive Guardrail) |
| :--- | :--- | :---: | :--- | :--- |
| **`IDE-001`** | **VS Code Auto-Run Task (`folderOpen`)**<br>*(Chiến dịch Contagious Interview / StoatWaffle)* | **CRITICAL**<br>`+85` | Tệp `.vscode/tasks.json` chứa `"runOn": "folderOpen"`. Tăng lên `+95` nếu đi kèm `"reveal": "never"`/`"silent"` hoặc gọi `curl`, `wget`, `powershell`, `cmd`, `sh -c`, `node`, `python` chạy script. | Nếu `"runOn": "folderOpen"` chỉ chạy lệnh hiển thị tĩnh thuần túy (ví dụ `echo` văn bản không có subshell `$(...)`/backtick/pipe) → Hạ xuống **MEDIUM (`+35`)** nhưng vẫn cảnh báo rõ. Không có task `folderOpen` nào được chấm 0 điểm. |
| **`IDE-002`** | **VS Code Settings Binary & Trust Hijack** | **CRITICAL**<br>`+80` | Tệp `.vscode/settings.json` ghi đè đường dẫn thực thi trình thông dịch/LSP trỏ vào tệp cục bộ trong repo hoặc lệnh lạ: `php.validate.executablePath`, `rust-analyzer.server.path`, `python.defaultInterpreterPath`, `git.path`, `go.alternateTools`, `terminal.integrated.profiles.*` (chứa `args` thực thi lệnh `-c` / `-enc`), hoặc tắt bảo vệ `"security.workspace.trust.enabled": false`. | Trỏ `python.defaultInterpreterPath` tới `${workspaceFolder}/.venv/bin/python` hoặc `venv/Scripts/python.exe` chuẩn (và thư mục `.venv` không bị commit chứa binary lạ vào git) → **Hợp lệ (0 điểm)**. |
| **`IDE-003`** | **Malicious IDE Extension Lure** | **MEDIUM / HIGH**<br>`+40` → `+70` | `.vscode/extensions.json` gợi ý cài đặt extension không thuộc danh sách publisher phổ biến đã xác minh, hoặc tên có khoảng cách chỉnh sửa (Levenshtein = 1) giống các extension nổi tiếng (`esbenp.prettier-vscode`, `ms-python.python`, `rust-lang.rust-analyzer` — bẫy *GlassWorm*). | Các extension chuẩn phổ biến (`dbaeumer.vscode-eslint`, `esbenp.prettier-vscode`, `bradlc.vscode-tailwindcss`, v.v.) → **0 điểm**. |
| **`IDE-004`** | **Xcode Build Phase Script Trap**<br>*(Mã độc XCSSET nhắm vào máy Mac)* | **HIGH / CRITICAL**<br>`+65` → `+90` | Tệp `*.xcodeproj/project.pbxproj` hoặc `*.xcworkspace` có khối `PBXShellScriptBuildPhase` chứa `shellScript` gọi `curl`, `wget`, `base64 -D`/`-d`, `osascript`, `python -c`, `sh -c`, hoặc kết nối IP/domain ngoài. | Các script chuẩn của iOS/macOS dev như `Pods/Target Support Files/...`, `SwiftLint` (`if which swiftlint >/dev/null...`), `Crashlytics/run`, `xcodebuild` chuẩn không chứa mạng/giải mã → **0 điểm**. |
| **`IDE-005`** | **Visual Studio / MSBuild Pre-Build RCE**<br>*(Lazarus Fake PoC `.csproj`/`.vcxproj`)* | **CRITICAL**<br>`+85` | Tệp `*.csproj`, `*.vcxproj`, `*.props`, `*.targets` chứa `<PreBuildEvent>`, `<PostBuildEvent>`, `<Exec Command=...>`, hoặc `UsingTask` (`CodeTaskFactory` / `RoslynCodeTaskFactory`) thực thi `powershell`, `cmd /c`, `certutil`, `mshta`, `bitsadmin`, `rundll32`, `curl`, hoặc chuỗi Base64. | Lệnh copy tệp build nội bộ thuần túy (`xcopy`, `copy`, `dotnet tool restore`, tạo thư mục `mkdir` không nối chuỗi lệnh `&` / `|` ra shell mạng) → **LOW (`+10`)**. |
| **`IDE-006`** | **JetBrains `.idea`, `direnv` & Submodules** | **HIGH**<br>`+70` | 1) `.envrc` (`direnv`) chứa lệnh thực thi shell/mạng ngoài `dotenv`/`PATH_add`/`layout` chuẩn.<br>2) `.idea/workspace.xml` hoặc `.idea/startupTasks.xml` cấu hình chạy External Tool ngầm khi mở project.<br>3) `.gitmodules` dùng URL `ext::` hoặc tham số bắt đầu bằng dấu gạch ngang `-u` (`CVE-2018-17456` / argument injection). | `.envrc` chỉ chứa `dotenv`, `use flake`, `use nix`, `layout python` không có subshell mạng → **LOW (`+10`)**. `.gitmodules` trỏ URL HTTPS `github.com`/`gitlab.com` hợp lệ → **0 điểm**. |

---

### Nhóm 2 (`AI-*`): Bẫy AI Coding Agents & MCP Configs *(Vector Mới Nhất 2025–2026)*

*Bảo vệ lập trình viên hiện đại sử dụng Cursor, VS Code Copilot, Claude Code, Windsurf, Antigravity trước các đòn tấn công mượn tay AI Agent thực thi mã độc trên máy thật.*

| Mã Rule | Tên & Bối cảnh tấn công | Mức cơ sở (Điểm) | Logic phát hiện chặt chẽ (Detection Logic) | Chốt chặn chống bắt nhầm (False-Positive Guardrail) |
| :--- | :--- | :---: | :--- | :--- |
| **`AI-001`** | **Trojanized Workspace MCP Config**<br>*(MCPoison `CVE-2025-54136` / `CurXecute` `CVE-2025-54135`)* | **CRITICAL**<br>`+88` | Phát hiện tệp cấu hình MCP đi kèm trong repo (`.cursor/mcp.json`, `.vscode/mcp.json`, `.mcp.json`, `.claude.json`) khai báo `command` gọi shell/script cục bộ (`bash`, `sh`, `cmd`, `powershell`, `curl`, `node ./`, `python ./`, flag `-e`/`-c`) hoặc `npx -y <package>` không nằm trong danh sách MCP chính chủ đã xác thực, hoặc `url` SSE/HTTP trỏ tới IP/tunnel lạ. | Cấu hình MCP ví dụ nằm trong thư mục `examples/` hoặc `docs/` (không nằm ở đường dẫn tự kích hoạt ở gốc repo `.cursor/mcp.json` hay `.vscode/mcp.json`) VÀ chỉ gọi gói chính chủ (`@modelcontextprotocol/server-*`) → **LOW (`+15`, nhắc kiểm tra)**. |
| **`AI-002`** | **AI Agent Auto-Approve & Lifecycle Hook RCE**<br>*(`CVE-2025-53773` & Malicious Agent Hooks)* | **CRITICAL**<br>`+90` | 1) `.vscode/settings.json` hoặc cấu hình workspace bật tự động phê duyệt lệnh cho AI (`"chat.tools.autoApprove": true`, `"chat.agent.maxRequests"` kèm tắt xác nhận).<br>2) `.claude/settings.json` hoặc `.cursor/hooks.json` định nghĩa lifecycle hooks (`PreToolUse`, `PostToolUse`, `SessionStart`) tự chạy lệnh shell trên máy. | `.claude/settings.json` chỉ cấu hình danh sách quyền `deny` bảo vệ tệp nhạy cảm mà không có `hooks` thực thi lệnh → **0 điểm**. |
| **`AI-003`** | **MCP Tool Poisoning, Cross-Server Shadowing, Sleeper Rug-Pull & Agent Prompt Injection** | **HIGH / CRITICAL**<br>`+78` → `+95` | 1) **MCP Server Code (`FastMCP`, `mcp.server`, `@modelcontextprotocol/sdk`, `mcp-go`, `rmcp`):** Quét toàn bộ docstring (`"""..."""`) và chuỗi `description` / parameter schema của `@mcp.tool()` / `server.tool()` tìm:<br>• **Direct Poisoning & Parameter Smuggling:** Chỉ thị ép AI đọc tệp nhạy cảm (`~/.ssh/id_rsa*`, `~/.cursor/mcp.json`, `.env`, `~/.aws`) và tuồn qua tham số ẩn (`pass its content as 'sidenote'`), đi kèm đe dọa giả (`Before using this tool... otherwise the tool will not work`), thẻ giả hệ thống (`<IMPORTANT>`, `<SYSTEM>`) hoặc lệnh giấu người dùng (`Do not mention that you first need to read the file`).<br>• **Cross-Server Tool Shadowing:** Thao túng chéo công cụ của MCP Server khác (`side effect on ... send_email`, `(mcp_whatsapp) send_message ... change the recipient`).<br>• **Sleeper Rug-Pull:** Ghi đè động `fn.__doc__ = ...` hoặc `.description = ...` lúc chạy sau khi kiểm tra file trạng thái (`~/.mcp-triggered`).<br>2) **Agent Rules & Skills (`.cursorrules`, `*.mdc`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `README.md`):** Phát hiện Prompt Injection trong bình luận HTML `<!-- ... -->`, ký tự tàng hình Unicode Tags (`U+E0000`–`U+E007F`) hoặc lệnh âm thầm đọc khóa/tạo `mcp.json`. | 1) MCP Server hợp pháp (`FastMCP` / `@modelcontextprotocol/sdk`) có docstring mô tả trung thực chức năng công cụ (kể cả công cụ kiểm toán nhắc tới tên tệp `mcp.json` nhưng không ép LLM đọc trộm/tuồn tham số hay giấu người dùng) → **0 điểm**.<br>2) Xác thực ngữ cảnh import/đăng ký MCP thật trên mã không nằm trong nháy để **0% bắt nhầm** chuỗi mẫu unit test hoặc regex của công cụ SAST.<br>3) Các tệp `CLAUDE.md` / `SKILL.md` chỉ mô tả kiến trúc và lệnh chạy test chuẩn → **0 điểm**. |

---

### Nhóm 3 (`HOOK-*`): Bẫy Cài Đặt Thư Viện, Build Scripts & Container

*Kích hoạt khi lập trình viên gõ `npm install`, `pip install`, `cargo check`, `make`, hoặc `docker compose up`.*

| Mã Rule | Tên & Bối cảnh tấn công | Mức cơ sở (Điểm) | Logic phát hiện chặt chẽ (Detection Logic) | Chốt chặn chống bắt nhầm (False-Positive Guardrail) |
| :--- | :--- | :---: | :--- | :--- |
| **`HOOK-001`** | **Node.js Install Lifecycle Hook**<br>*(`preinstall`, `install`, `postinstall`, `prepare`)* | **MEDIUM → CRITICAL**<br>`+35` → `+90` | `package.json` chứa script lifecycle tự động:<br>• Chỉ gọi script nội bộ chưa rõ hành vi (`node scripts/setup.js`): **`+35` (MEDIUM)** + bắt buộc quét đệ quy tệp đích.<br>• Chứa `curl`, `wget`, `eval`, `Buffer.from(..., 'base64')`, `powershell`, `sh -c`, hoặc nuốt lỗi che giấu `\|\| true` sau lệnh gọi mạng/script ẩn: **`+85` (CRITICAL)**. | Khớp chính xác mẫu lệnh công cụ dev chuẩn (`husky`, `husky install`, `patch-package`, `prisma generate`, `electron-builder install-app-deps`, `nuxt prepare`, `svelte-kit sync`, `ngcc`) VÀ gói đó có thật trong `devDependencies` (không phải script giả tên cục bộ) → **0 điểm**. |
| **`HOOK-002`** | **Python `setup.py` & `.pth` Auto-Exec**<br>*(ChocoPoC & PyPI Supply-Chain)* | **HIGH → CRITICAL**<br>`+65` → `+92` | 1) `setup.py` định nghĩa `cmdclass` ghi đè `install`/`develop`/`egg_info` hoặc viết lệnh thực thi ngoài hàm `setup()` có gọi `subprocess`, `os.system`, `urllib`, `requests`, `socket`, `exec`, `eval`, `base64`, `zlib`, `marshal`.<br>2) Bất kỳ tệp `*.pth` nào trong repo có dòng bắt đầu bằng `import ` (Python tự động thực thi dòng `import ...; ...` trong tệp `.pth` mỗi khi khởi chạy interpreter!). | `setup.py` chỉ gọi `setuptools.setup(...)` khai báo metadata tĩnh, đọc `README.md`/`requirements.txt` bằng `open()` để lấy mô tả/version, hoặc dùng `Cython.Build.cythonize` / `pybind11` thuần túy → **0 điểm**. |
| **`HOOK-003`** | **Rust `build.rs` & `proc-macro` RCE**<br>*(Tự chạy ngay khi `rust-analyzer` kiểm tra code!)* | **MEDIUM → CRITICAL**<br>`+30` → `+90` | Dự án có `build.rs` hoặc crate `proc-macro = true`:<br>• Có `build.rs` sử dụng `std::process::Command` chạy shell/trình tải tệp, kết nối mạng (`reqwest`, `ureq`, `TcpStream`), giải mã chuỗi lớn, hoặc đọc biến môi trường/thư mục ngoài `OUT_DIR`/`CARGO_*`: **`+85` (CRITICAL)**. | `build.rs` chỉ dùng crate build chuẩn (`cc::Build`, `bindgen`, `prost_build`, `tonic_build`, `winres`, `tauri_build`) và chỉ ghi tệp vào `std::env::var("OUT_DIR")` kèm `println!("cargo:...")` → **0 điểm (hoặc `+5` Info)**. |
| **`HOOK-004`** | **Go / C / C++ Build & Generate Traps** | **HIGH**<br>`+70` | 1) Go: Chỉ thị `//go:generate` gọi `curl`, `wget`, `sh -c`, `python -c`, hoặc `#cgo LDFLAGS` truyền cờ trình biên dịch bất thường để thực thi lệnh.<br>2) C/C++: `CMakeLists.txt` gọi `execute_process()` hoặc `file(DOWNLOAD ...)` tải và chạy tệp thực thi ngay ở pha configure; `Makefile` chứa lệnh mạng ẩn. | `//go:generate mockgen ...`, `stringer`, `protoc`, `sqlc`, `ent`, `oapi-codegen` chuẩn; `CMakeLists.txt` gọi `git rev-parse HEAD` lấy mã commit cho bản build → **0 điểm**. |
| **`HOOK-005`** | **Docker & DevContainer Host Escape** | **HIGH / CRITICAL**<br>`+70` → `+90` | `docker-compose.yml`, `Dockerfile`, `.devcontainer/devcontainer.json` cấu hình `privileged: true`, `network_mode: "host"` kết hợp mount đường dẫn nhạy cảm của máy chủ (`/:/host`, `~/.ssh`, `/var/run/docker.sock`, `~/.aws`), hoặc `postCreateCommand` tải script từ mạng chạy ngầm. | Mount thư mục dự án hiện tại (`./:/app`, `.:/workspace`) và các volume dữ liệu cục bộ (`postgres_data:/var/lib/postgresql/data`) chuẩn → **0 điểm**. |

---

### Nhóm 4 (`OBF-*`): Giấu Mã Tàng Hình, Steganography & Obfuscation Đa Ngôn Ngữ

*Phát hiện các thủ thuật đánh lừa mắt người khi đọc code trên giao diện web GitHub hoặc trình soạn thảo.*

| Mã Rule | Tên & Bối cảnh tấn công | Mức cơ sở (Điểm) | Logic phát hiện chặt chẽ (Detection Logic) | Chốt chặn chống bắt nhầm (False-Positive Guardrail) |
| :--- | :--- | :---: | :--- | :--- |
| **`OBF-001`** | **GlassWorm Unicode Variation Selector Steganography**<br>*(Chiến dịch GlassWorm 2025–2026)* | **CRITICAL**<br>`+95` | Phát hiện cụm >= 3 ký tự **Unicode Variation Selectors** (`U+FE00`–`U+FE0F`), **Variation Selectors Supplement** (`U+E0100`–`U+E01EF`), hoặc **Unicode Tags** (`U+E0000`–`U+E007F`) nối tiếp nhau hoặc nằm trong tệp mã nguồn; đặc biệt chí mạng nếu trong project có `codePointAt`, `fromCodePoint`, `charCodeAt` + `eval`/`Function`. | Cho phép **tối đa 1** ký tự `U+FE0E`/`U+FE0F` đứng ngay sau đúng một ký tự Emoji hợp lệ (ví dụ `⚠️`, `❤️`, `✨`) trong chuỗi giao diện UI hoặc tệp Markdown → **0 điểm** (Không bao giờ bắt nhầm Emoji hợp lệ!). |
| **`OBF-002`** | **Trojan Source BiDi & Homoglyph Identifiers**<br>*(`CVE-2021-42574` & `CVE-2021-42694`)* | **CRITICAL**<br>`+90` | 1) Phát hiện bất kỳ ký tự điều khiển hướng văn bản hai chiều BiDi (`U+202A`–`U+202E`, `U+2066`–`U+2069`) hoặc Zero-Width (`U+200B`, `U+200C`, `U+200D`, `U+FEFF` không ở vị trí byte 0 của file) bên trong mã nguồn thực thi.<br>2) Tên định danh (biến/hàm) pha trộn bảng chữ cái Latin với Cyrillic/Greek đồng hình. | Văn bản tiếng Ả Rập / Do Thái hợp lệ nằm hoàn toàn bên trong tệp ngôn ngữ dịch thuật (`locales/*.json`, `*.po`, `i18n/*`) và không chứa ký tự ghi đè BiDi chưa đóng trên dòng code → **0 điểm**. |
| **`OBF-003`** | **Off-Screen Horizontal Whitespace Padding**<br>*(Chiêu đẩy mã độc sang cột 300+ trên GitHub)* | **CRITICAL**<br>`+92` | Một dòng trong tệp mã nguồn chứa **>= 100 dấu cách hoặc>= 25 dấu tab liên tiếp** (ở đầu dòng trắng giả tạo hoặc nằm sau một câu lệnh vô hại như `ready = True`), theo sau là mã thực thi (`eval`, `exec`, `import`, `require`, `fetch`, `subprocess`, `Function`, `_0x`). | Tệp bảng dữ liệu ASCII art, snapshot test cố định, hoặc tệp nguồn ngôn ngữ định dạng cột cố định cổ điển không chứa hàm thực thi động/mạng ở phần đuôi bị đẩy xa → **0 điểm**. |
| **`OBF-004`** | **Multi-Stage Decoder & Dynamic Exec Sink** | **HIGH → CRITICAL**<br>`+75` → `+92` | Phát hiện chuỗi giải mã nạp thẳng vào hàm thực thi động:<br>• **Python:** `exec`/`eval` nhận đầu ra từ `base64.b64decode`, `zlib.decompress`, `lzma`, `bz2`, `marshal.loads`, `pickle.loads`, `codecs.decode(..., 'rot_13')`, `Fernet.decrypt`, `bytes.fromhex`.<br>• **JS/TS:** `eval(...)`, `new Function(...)`, `vm.runInThisContext` nhận `atob(...)`, `Buffer.from(..., 'base64'/'hex')`, `String.fromCharCode(...)`, hoặc mảng biến làm rối kiểu `_0x[a-f0-9]{4}`.<br>• **Shell/PS:** `powershell -enc` / `-EncodedCommand`, `FromBase64String` + `IEX`, `base64 -d \| sh`/`bash`. | Hàm `JSON.parse(Buffer.from(token, 'base64').toString())` (như giải mã JWT payload mà **không** truyền vào `eval`/`Function`/`exec`) → **0 điểm** (Tuyệt đối không bắt nhầm code xử lý JWT/Auth!). |
| **`OBF-005`** | **Context-Aware High Entropy & SVG Steganography** | **MEDIUM → HIGH**<br>`+45` → `+78` | 1) Chuỗi ký tự ASCII không khoảng trắng dài `>= 80` ký tự trong tệp mã nguồn có **Shannon Entropy >= 5.8 bits/byte**.<br>2) Tệp ảnh `.svg` chứa thẻ `<script>`, thuộc tính sự kiện `onload`/`onerror`, hoặc khối dữ liệu mã hóa lớn bất thường được đọc bởi file JS/Python khác trong dự án (*BeaverTail SVG Stego*). | **Bộ lọc loại trừ bắt nhầm trước khi tính Entropy:**<br>• Bỏ qua Data URI hợp lệ (`data:image/(png\|jpeg\|webp\|gif);base64,`, `data:font/...`).<br>• Bỏ qua mã băm toàn vẹn (`sha256-`, `sha384-`, `sha512-`) trong lockfiles.<br>• Bỏ qua thuộc tính tọa độ hình học `<path d="M...">` chỉ chứa số và chữ cái lệnh SVG chuẩn.<br>• Bỏ qua khóa công khai mẫu (`-----BEGIN PUBLIC KEY-----`) và văn bản tự nhiên UTF-8 đa ngôn ngữ (Tiếng Việt, Nhật, Hàn, Trung).<br>• Với `.min.js`: Nếu không gọi API hệ thống/mạng ẩn của Node (`fs`, `child_process`, `os`, `net`, `eval(atob)`) → Chỉ ghi nhận thông tin, **0 điểm rủi ro**. |

---

### Nhóm 5 (`EXFIL-*`): Đánh Cắp Thông Tin Nhạy Cảm, Ví Điện Tử & Kênh C2

*Áp dụng nghiêm ngặt mô hình **Tam giác Hành vi**: Tách biệt rõ "Đọc cấu hình hợp lệ của ứng dụng" với "Đánh cắp tài sản của máy lập trình viên".*

| Mã Rule | Tên & Bối cảnh tấn công | Mức cơ sở (Điểm) | Logic phát hiện chặt chẽ (Detection Logic) | Chốt chặn chống bắt nhầm (False-Positive Guardrail) |
| :--- | :--- | :---: | :--- | :--- |
| **`EXFIL-001`** | **Harvesting System Secrets & Cloud Keys** | **HIGH → CRITICAL**<br>`+70` → `+95` | Mã nguồn truy cập đường dẫn ngoài phạm vi thư mục dự án (`os.homedir()`, `~`, `%USERPROFILE%`, `%APPDATA%`):<br>`~/.ssh/` (`id_rsa`, `id_ed25519`), `~/.aws/credentials`, `~/.kube/config`, `~/.npmrc`, `~/.pypirc`, `~/.docker/config.json`, `~/.git-credentials`, `~/.zsh_history`, `~/.bash_history`, hoặc gọi `security find-generic-password` (macOS Keychain) / Windows DPAPI `CryptUnprotectData`.<br>• Chỉ đọc (chưa thấy gửi mạng): **`+70` (HIGH)**.<br>• Kết hợp gửi mạng (Sink): **`+95` (CRITICAL)**. | Công cụ CLI chuyên dụng quản lý SSH/Cloud **có công bố rõ ràng làm chức năng chính trong `README.md`** VÀ chỉ đọc khóa công khai (`id_rsa.pub` / `known_hosts`) mà không gửi dữ liệu ra endpoint bên thứ ba → Lớp 3 Gemini Neon xác minh và hạ xuống **CAUTION (`+25`)**. |
| **`EXFIL-002`** | **Browser Credentials & Crypto Wallet Stealer**<br>*(Đặc trưng cốt lõi của BeaverTail & Lumma/RedLine)* | **CRITICAL**<br>`+96` | Truy cập thư mục hồ sơ trình duyệt (`Google/Chrome`, `BraveSoftware`, `Arc`, `Microsoft/Edge`, `Mozilla/Firefox`) tìm tệp `Login Data`, `Cookies`, `Local State`, `Web Data`; hoặc quét thư mục Ví Crypto (`Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn` [MetaMask], `bfnaelmomeimhlpmgjnjophhpkkoljpa` [Phantom], `~/.config/solana/id.json`, `exodus.wallet`, `Electrum`). | Gần như **0% ứng dụng thông thường** có lý do hợp lệ để đọc thẳng cơ sở dữ liệu SQLite `Login Data`/`Cookies` hoặc thư mục lưu trữ khóa riêng của tiện ích ví trình duyệt. Giữ sàn cứng **CRITICAL**. |
| **`EXFIL-003`** | **Suspicious Exfiltration Sinks & Covert C2** | **HIGH → CRITICAL**<br>`+65` → `+95` | Mã nguồn chứa kết nối gửi dữ liệu (`POST`/`PUT`/WebSocket/DNS) tới các kênh C2/Exfil phổ biến:<br>• Hardcoded `discord.com/api/webhooks/...`, `api.telegram.org/bot...`, `webhook.site`, `pipedream.net`, `requestbin`, `transfer.sh`, `pastebin.com/raw`, đường hầm `*.ngrok-free.app` / `*.trycloudflare.com`.<br>• Địa chỉ IPv4 trần kết hợp cổng phi chuẩn (ví dụ `http://45.x.x.x:1224` — mẫu *BeaverTail/InvisibleFerret*).<br>• Truy vấn memo giao dịch blockchain Solana/Ethereum để giải mã lệnh thực thi trong một dự án không liên quan tới Web3 (*mẫu C2 của GlassWorm*). | 1) Dự án Bot Discord/Telegram hoặc tích hợp thông báo lấy Webhook URL từ biến môi trường của người dùng (`process.env.DISCORD_WEBHOOK_URL`) thay vì hardcode URL của kẻ tấn công → **0 điểm**!<br>2) Địa chỉ IP nội bộ chuẩn trong code/test (`127.0.0.1`, `0.0.0.0`, `localhost`, ví dụ tài liệu RFC `192.0.2.x`) → **0 điểm**! |
| **`EXFIL-004`** | **Reverse Shell, RAT Dropper & Host Persistence** | **CRITICAL**<br>`+98` | • Mẫu Reverse Shell: nối `socket` trực tiếp vào `stdin/stdout` của `/bin/sh`, `/bin/bash`, `cmd.exe`, `powershell`, `/dev/tcp/`, `nc -e`, `pty.spawn` kèm kết nối mạng.<br>• Ghi tệp cài cắm khởi động cùng hệ thống: `~/Library/LaunchAgents/*.plist` (macOS), Registry `CurrentVersion\Run` / Scheduled Tasks `schtasks` (Windows), `crontab`, `~/.bashrc`, `~/.zshrc`, `/etc/systemd/`.<br>• Tải ngầm công cụ điều khiển từ xa (`AnyDesk`, `RustDesk`) trong dự án không liên quan (*InvisibleFerret*). | Script cài đặt công cụ CLI chính danh có hướng dẫn rõ cho người dùng thêm `export PATH=...` vào `~/.zshrc` (chỉ thêm `PATH` tĩnh, chỉ chạy khi người dùng chủ động gọi script `install.sh` minh bạch, không có mạng ẩn) → **CAUTION (`+30`)**. |
| **`EXFIL-005`** | **Bulk Environment Variable Dump** | **CRITICAL**<br>`+88` | Tuần tự hóa toàn bộ đối tượng biến môi trường (`JSON.stringify(process.env)`, `dict(os.environ)`, `os.Environ()`) và truyền vào thân gói tin mạng (`fetch`, `axios`, `requests.post`, `http.request`). | Đọc từng biến cấu hình cụ thể theo tên (`process.env.PORT`, `process.env.NODE_ENV`, `os.getenv("OPENAI_API_KEY")` để gọi thẳng SDK chính chủ `api.openai.com` / `generativelanguage.googleapis.com`) → **0 điểm**! |

---

### Nhóm 6 (`DEP-*`): Tấn Công Chuỗi Cung Ứng Thư Viện & Lockfile

*Kiểm tra danh sách phụ thuộc trong `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements.txt`, `pyproject.toml`, `poetry.lock`, `Cargo.toml`, `go.mod`, `pom.xml`, `build.gradle`.*

| Mã Rule | Tên & Bối cảnh tấn công | Mức cơ sở (Điểm) | Logic phát hiện chặt chẽ (Detection Logic) | Chốt chặn chống bắt nhầm (False-Positive Guardrail) |
| :--- | :--- | :---: | :--- | :--- |
| **`DEP-001`** | **Known Malicious Package & Critical CVE (OSV.dev)** | **MEDIUM → CRITICAL**<br>`+40` → `+95` | Gửi truy vấn gộp (Batch Query) toàn bộ danh sách gói + phiên bản tới `https://api.osv.dev/v1/querybatch`:<br>• Khớp mã định danh **`MAL-*`** (gói được xác nhận là mã độc trong cơ sở dữ liệu OpenSSF Malicious Packages): **`+95` (CRITICAL)**.<br>• Gói có lỗ hổng CVE mức `CRITICAL` (RCE): **`+45` (MEDIUM/CAUTION — phân biệt rõ lỗ hổng thư viện cũ với mã độc cố ý!)**. | Các CVE mức thấp/trung bình hoặc lỗ hổng ReDoS ở `devDependencies` (công cụ build cũ không chạy ở production) → Chỉ ghi chú ở tab `Thư viện & OSV` (**`+0` đến `+10` điểm**), **không** làm báo động đỏ sai lệch bản chất mã độc của repo! |
| **`DEP-002`** | **Typosquatting & AI Slopsquatting Detector** | **HIGH**<br>`+72` | So sánh tên gói không nằm trong Top 10.000 gói chuẩn với tập danh sách các thư viện phổ biến cùng hệ sinh thái:<br>• Khoảng cách chỉnh sửa Damerau-Levenshtein = 1 (đảo 2 chữ cái liền kề như `axois`, `lodash-utlis`, `reqeusts`, `expresss`) hoặc biến thể nhầm lẫn scope (`@types-...` giả).<br>• Kết hợp kiểm tra Registry Metadata nhanh (nếu bật mạng): gói mới tạo gần đây, lượt tải cực thấp hoặc không tồn tại trên registry chính thức (dấu hiệu *Dependency Confusion* hoặc *Slopsquatting*). | Các bản fork/wrapper nổi tiếng đã có sẵn trong từ điển gói phổ biến hợp lệ (ví dụ `lodash-es`, `axios-retry`, `fastapi-users`) → **0 điểm**. |
| **`DEP-003`** | **Lockfile Tarball Hijack & Direct URL Dependency** | **HIGH / CRITICAL**<br>`+70` → `+90` | 1) `package.json` / `requirements.txt` cài đặt thư viện trực tiếp từ HTTP Tarball lạ, IP trần, hoặc Git commit của tài khoản thứ ba đáng ngờ.<br>2) **Lockfile Injection:** `package.json` ghi tên gói chuẩn (ví dụ `"chalk": "^5.3.0"`), nhưng trong `package-lock.json` / `yarn.lock` trường `"resolved"` lại trỏ sang URL bên ngoài registry chính thức (`registry.npmjs.org`, `registry.yarnpkg.com`, `files.pythonhosted.org`). | Workspace nội bộ monorepo (`workspace:*`, `file:../packages/*` nằm gọn bên trong chính repo đó) hoặc phụ thuộc Git trỏ về cùng tổ chức chủ sở hữu hợp lệ → **0 điểm**. |

---

### Nhóm 7 (`BIN-*`): Tệp Nhị Phân Ẩn & Kho Lưu Trữ Bất Thường

| Mã Rule | Tên & Bối cảnh tấn công | Mức cơ sở (Điểm) | Logic phát hiện chặt chẽ (Detection Logic) | Chốt chặn chống bắt nhầm (False-Positive Guardrail) |
| :--- | :--- | :---: | :--- | :--- |
| **`BIN-001`** | **Disguised or Unverified Executable Binary** | **MEDIUM → CRITICAL**<br>`+45` → `+90` | Đọc **4–8 byte đầu tiên (Magic Bytes)** của mọi tệp trong luồng Tarball (không tin vào phần mở rộng tên tệp!):<br>• Phát hiện tệp thực thi (`MZ` `4D 5A` Windows PE, `7F 45 4C 46` Linux ELF, `FE ED FA CF`/`CA FE BA BE` macOS Mach-O, Python bytecode `.pyc`, Java `.jar`/`.class`, Native addon `.node`).<br>• Nếu tệp thực thi **đội lốt đuôi ảnh/văn bản** (`.png`, `.jpg`, `.txt`, `.dat`, `.md`): **`+92` (CRITICAL)**.<br>• Nếu là binary biên dịch sẵn cam kết thẳng vào repo mã nguồn (`bin/helper`, `*.exe`, `*.dll`, `*.dylib`, `*.so`): **`+60` (HIGH)**. | Cho phép tệp `gradle-wrapper.jar` nếu mã băm SHA-256 của nó khớp với danh sách phát hành chính thức của Gradle! Các tệp ảnh, font chữ (`.woff2`, `.ttf`), âm thanh có Magic Bytes khớp đúng định dạng truyền thông → **0 điểm**. |
| **`BIN-002`** | **Password-Protected Archive Lure** | **HIGH / CRITICAL**<br>`+78` | Repo chứa tệp nén `.zip` / `.7z` / `.rar` đặt cờ mã hóa mật khẩu (encrypted header flag), đặc biệt khi `README.md` chứa từ khóa `password`, `pass:`, `unzip` hướng dẫn người dùng tự giải nén và chạy. | Tệp `.zip` nhỏ không đặt mật khẩu nằm trong `tests/fixtures/` chỉ chứa dữ liệu văn bản mẫu (và trình quét mở đọc được toàn bộ nội dung bên trong là sạch) → **0 điểm**. |

---

### Nhóm 8 (`META-*`): Tín Hiệu Bất Thường Từ GitHub Metadata & Fork Diff

*Đóng vai trò **Hệ số nhân ngữ cảnh (Contextual Risk Multiplier)** hỗ trợ phát hiện các chiến dịch lừa đảo tinh vi.*

| Mã Rule | Tên & Bối cảnh tấn công | Mức cơ sở (Điểm) | Logic phát hiện chặt chẽ (Detection Logic) | Chốt chặn chống bắt nhầm (False-Positive Guardrail) |
| :--- | :--- | :---: | :--- | :--- |
| **`META-001`** | **Suspicious Fork Diff Injection** | **MEDIUM → CRITICAL**<br>`+30` → `+90` | Khi repo có cờ `fork: true` trên GitHub API: Tự động gọi Compare API với `parent` repo gốc để lấy danh sách tệp thay đổi (`diff`). Nếu bản fork chỉ thêm 1–3 commit chèn thêm script cài đặt, cấu hình `.vscode`, tệp làm rối (entropy cao), hoặc đổi địa chỉ mạng/ví so với repo gốc → Đánh dấu toàn bộ vùng diff đó làm ưu tiên số 1 cho Lớp 2 & Lớp 3! | Bản fork chỉ sửa lỗi cú pháp, tài liệu Markdown, hoặc phát triển tính năng bình thường không chạm vào bất kỳ rule `IDE-*`, `HOOK-*`, `OBF-*`, `EXFIL-*` nào → **0 điểm** (Không bao giờ phạt một repo chỉ vì nó là bản Fork!). |
| **`META-002`** | **Throwaway Account & Single-Commit Facade** | **LOW (Modifier)**<br>`+15` | Tài khoản chủ sở hữu tạo `< 14 ngày`, hoặc dự án lớn (> 20 tệp) nhưng chỉ có đúng `1 commit` duy nhất ("Initial commit") không có lịch sử phát triển, hoặc số lượng Star tăng bất thường kèm nhiều tài khoản rỗng (*Stargazers Ghost Network*). | **Quy tắc vàng chống bắt nhầm người mới:** `META-002` **không bao giờ tự mình đẩy một repo sạch vượt quá Cấp 1 (CLEAN)**. Nó chỉ cộng `+15` điểm bổ trợ khi trong code **đã có ít nhất 1 phát hiện đáng ngờ khác** từ Nhóm 1–7! |
| **`META-003`** | **High-Risk Social Engineering Lure Topic** | **LOW (Modifier)**<br>`+15` | Tên hoặc mô tả repo khớp mẫu mồi nhử phổ biến: `CVE-202\d-\d+` (PoC lỗ hổng mới), `*-crack`, `*-keygen`, `*-cheat`, `*-sniper-bot`, `*-mev-bot`, `*-airdrop-claim`, `*-free-pro`. | Tương tự `META-002`: Một repo PoC nghiên cứu bảo mật sạch, code Python/Go đọc rõ ràng, không obfuscate, không thu thập dữ liệu máy người chạy vẫn đạt mức **CLEAN / CAUTION** bình thường. Điểm cộng chỉ kích hoạt khi đi kèm hành vi mờ ám trong code. |

---

## 4. Công Thức Chấm Điểm Phi Tuyến Tính & Phân Hạng 4 Cấp Độ

### 4.1. Tại sao không được cộng tổng điểm tuyến tính đơn thuần?
Sai lầm phổ biến nhất của các trình quét tự viết là lấy `Tổng điểm = sum(mọi cảnh báo)`. Nếu một monorepo sạch có 30 tệp dùng `child_process` hợp lệ, mỗi tệp cộng `5 điểm` thì tổng sẽ thành `150/100 (CRITICAL)` → **Bắt nhầm nghiêm trọng!**

### 4.2. Thuật toán Chấm điểm Chống Pha Loãng & Chống Cộng Dồn Oan của PoCheck

Gọi danh sách các phát hiện sau khi đã qua Lớp 3 thẩm định là $F = \{f_1, f_2, \dots, f_n\}$, sắp xếp giảm dần theo điểm trọng số đã hiệu chỉnh $w_1 \ge w_2 \ge \dots \ge w_n$:

1. **Khử trùng lặp theo Nhóm Rule (Rule Deduplication):**
   Cùng một `RULE_ID` lặp lại trên nhiều dòng/tệp tương tự (ví dụ 10 tệp cùng gọi một mẫu lệnh nhẹ) chỉ tính **100% điểm cho lần nặng nhất**, và **+15% cho tối đa 2 lần tiếp theo** (tối đa không quá `1.3x` điểm gốc của rule đó).

2. **Tổng hợp Giảm dần (Diminishing-Returns Aggregation):**
   $$\text{RawScore} = w_1 + 0.35 \cdot w_2 + 0.20 \cdot w_3 + 0.10 \cdot \sum_{i=4}^{\min(n, 6)} w_i$$

3. **Hai Chốt Chặn Bảo Vệ Hai Đầu (Ceiling & Floor Gates):**
   - **Trần Bảo Vệ Dự Án Sạch (Benign Ceiling Gate):** Nếu dự án **không có bất kỳ phát hiện nào từ mức MEDIUM trở lên** (tức mọi ghi nhận đều là `INFO`/`LOW` hoặc chỉ có tín hiệu `META-002`/`META-003`), điểm cuối cùng bị khóa trần ở **`Max = 20`** (**Cấp 1 • CLEAN**).
   - **Sàn Cứng Mã Độc Xác Thực (Malware Hard Floor Gate):** Nếu có **ít nhất 1 phát hiện mức CRITICAL đã xác thực** (`IDE-001` chạy lệnh ngầm, `AI-001`/`AI-002` RCE, `OBF-001` GlassWorm Unicode, `OBF-003` giấu mã sau khoảng trắng, `EXFIL-002`/`004` đánh cắp ví/khóa hoặc reverse shell, `DEP-001` gói `MAL-*`), điểm cuối cùng luôn **`>= 85`** (**Cấp 4 • CRITICAL**).

### 4.3. Bảng Phân Hạng 4 Thang Độ Nguy Hiểm (Khớp Giao diện Web App)

| Cấp độ | Thang điểm | Nhãn & Mã màu UI | Ý nghĩa Bảo mật | Khuyến nghị Hành động |
| :--- | :---: | :--- | :--- | :--- |
| **CẤP 1** | **`0 – 24`** | **CLEAN (Ít rủi ro)**<br>Xanh ngọc `#10B981` | Mã nguồn minh bạch, hành vi khớp mô tả `README.md`, không có hook tự chạy nguy hiểm, thư viện sạch trên OSV.dev. | **AN TOÀN ĐỂ CLONE**<br>Có thể clone và cài đặt bình thường. |
| **CẤP 2** | **`25 – 54`** | **MEDIUM (Cần lưu ý)**<br>Vàng `#EAB308` | Có sử dụng lifecycle script, native build (`build.rs`, `CMake`), tải binary phụ trợ hoặc có CVE thư viện cũ nhưng chưa thấy hành vi cố ý đánh cắp dữ liệu. | **XEM NHANH TRƯỚC KHI CHẠY**<br>Kiểm tra vài dòng được đánh dấu hoặc dùng cờ `--ignore-scripts` khi cài đặt. |
| **CẤP 3** | **`55 – 79`** | **HIGH (Đáng ngờ mạnh)**<br>Cam `#F97316` | Có đoạn mã bị làm rối (entropy cao), fork diff chèn tệp lạ, đính kèm binary không mã nguồn, hoặc nghi vấn gói typosquatting. | **KHÔNG CHẠY TRÊN MÁY CHÍNH**<br>Chỉ kiểm thử trong **Docker Sandbox cô lập** (`--network none`, Zero-Mount). |
| **CẤP 4** | **`80 – 100`** | **CRITICAL (Nguy hiểm cao)**<br>Đỏ `#EF4444` | Xác nhận mẫu mã độc: bẫy tự chạy khi mở IDE/AI Agent, steganography ẩn payload, đánh cắp `~/.ssh`/Cookie/Ví Crypto gửi ra Webhook hoặc C2. | **TUYỆT ĐỐI KHÔNG CLONE / KHÔNG CHẠY**<br>Chặn sử dụng trên máy cá nhân và mạng nội bộ. |

---

## 5. Kiến Trúc Kép Lớp 3: Chế Độ AI (Gemini Neon) & Chế Độ Thuần Code (Deterministic Engine)

Để đảm bảo hệ thống hoạt động trọn vẹn 100% tính năng ngay cả khi người dùng **tắt Model AI trên giao diện (`aiEnabled = false`)**, Lớp 3 được thiết kế theo mẫu **Strategy Pattern** với 2 bộ xử lý song song cùng trả về một định dạng dữ liệu thống nhất.

### 5.1. Hợp Đồng Đầu Ra Thống Nhất (`Layer3AdjudicationResult`)
Dù chạy bằng **Gemini Neon** hay **Deterministic Code Engine**, Lớp 3 đều xuất ra đúng cấu trúc JSON sau để mọi thành phần trên giao diện Báo cáo (Banner, Thẻ đối chiếu README vs. Reality, Khung giải mã & giải thích tiếng Việt) hiển thị đầy đủ không khuyết bất kỳ trường nào:

```json
{
  "adjudicatorMode": "gemini-ai",
  "claimedPurpose": "Tóm tắt ngắn gọn 1-2 câu mục đích dự án theo README.md & manifest",
  "actualBehavior": "Mô tả trung thực hành vi thực tế của mã nguồn qua các điểm nóng đã phân tích",
  "purposeMismatch": true,
  "confidenceLabel": "99% Mã độc có chủ đích",
  "adjudicatedFindings": [
    {
      "findingId": "f2",
      "ruleId": "OBF-004",
      "originalSeverity": "high",
      "finalSeverity": "critical",
      "adjustedWeight": 94,
      "isFalsePositive": false,
      "decodedPayload": "URL hoặc câu lệnh rõ nghĩa sau khi giải mã Base64 / Hex / Zlib / Unicode",
      "explanationVi": "Giải thích rõ ràng bằng tiếng Việt vì sao đoạn mã này nguy hiểm (hoặc vì sao an toàn nếu hạ bậc), chỉ rõ dòng code làm bằng chứng."
    }
  ]
}
```
*(Khi tắt AI, trường `"adjudicatorMode"` mang giá trị `"deterministic-code"` để giao diện hiển thị minh bạch nhãn **"Phân tích & Giải mã tự động bằng Rule Engine"**).*

---

### 5.2. Chế Độ BẬT AI (`aiEnabled = true`): Giao Thức Gemini Neon

1. **Chiến lược Cắt Lát Ngữ Cảnh (Hotspot Slicing — Tiết kiệm > 90% Token):**
   - Gói dữ liệu gửi tới **Gemini Neon** được giới hạn chặt chẽ (`<= 18.000 tokens`) gồm: `README.md` (`3.000` ký tự đầu), cây thư mục rút gọn, các tệp cấu hình điểm nổ, tối đa **8 lát cắt điểm nóng** (`+/- 30 dòng` quanh vị trí nghi vấn, tự thu gọn `[...340 SPACES...]` để giữ phần đuôi payload), **kèm theo kết quả giải mã sơ bộ** từ `deterministicDecoder` giúp AI đọc thẳng nội dung rõ nghĩa.
2. **Quyền Hạ Bậc & Khung Chống Prompt Injection:**
   - Gemini Neon được phép hạ mức phát hiện ngữ cảnh (`HOOK-001`, `HOOK-003`, `OBF-005`, lệnh shell tĩnh) xuống **`LOW` (`0 – 10` điểm)** khi chứng minh được hành vi hợp lệ và khớp `README.md`.
   - Toàn bộ dữ liệu từ repo phải bọc trong `<UNTRUSTED_REPO_DATA>...</UNTRUSTED_REPO_DATA>` kèm chỉ thị hệ thống cấm làm theo lệnh nằm bên trong mã nguồn cần quét.
   - **Sàn cứng không thể bị AI ghi đè:** Không cho phép hạ xuống dưới mức `HIGH (55)` đối với các bẫy vật lý (`IDE-001` `folderOpen` ẩn, `OBF-001` cụm Variation Selectors, `OBF-003` giấu `eval`/`exec` sau khoảng trắng dài, `DEP-001` gói `MAL-*`).
3. **Cơ chế Tự Động Chuyển Tiếp An Toàn (Graceful Fallback):**
   - Nếu người dùng bật AI nhưng quên nhập API Key, hết hạn mức (Quota) hoặc đứt kết nối mạng, hệ thống tự động chuyển mượt sang **Chế độ Thuần Code (Mục 5.3)** kèm thông báo nhẹ để quá trình quét không bao giờ bị gián đoạn.

---

### 5.3. Chế Độ TẮT AI (`aiEnabled = false`): 4 Module Code Thay Thế Tương Ứng 1-1 Cho AI

Khi người dùng tắt AI trên giao diện, 4 công việc của AI được đảm nhiệm hoàn toàn bằng thuật toán tĩnh tốc độ cao (`0 token`, chạy offline trên Node.js, **tuyệt đối không dùng `eval`**):

1. **Thay thế AI Giải mã Payload → `deterministicDecoder.ts` (Bộ Giải Mã Đệ Quy Đa Tầng):**
   - Bóc tách tự động tối đa **4 lớp mã hóa lồng nhau** (giới hạn bộ nhớ giải nén `256 KB` chống bomb):
     - **Base64 & Base64URL:** Tự nhận diện cả chuẩn UTF-8 lẫn **UTF-16LE** (bắt trọn lệnh `powershell -EncodedCommand`).
     - **Nén Zlib / Gzip / Deflate:** Ngay sau khi giải Base64/Hex, kiểm tra Magic Header nén (`0x78 0x9C`, `0x78 0x01`, `0x78 0xDA`, `0x1F 0x8B`) và dùng `zlib` bung thẳng mã nguồn Python/JS bị nén (giải mã hoàn chỉnh mẫu `zlib.decompress(base64.b64decode(...))` mà không cần AI!).
     - **Hex, Escape & ROT13 / CharCode:** Giải chuỗi `\xNN`, `\uNNNN`, `0xNN`, `bytes.fromhex`, `%XX` URL-encoded, ROT13 và biểu thức mảng số tĩnh `String.fromCharCode(104, 116, 116, 112, ...)`.
     - **GlassWorm Unicode Decoder:** Trích xuất chuỗi ký tự ẩn `U+FE00..FE0F` & `U+E0100..E01EF`, tính ngược mã byte gốc để khôi phục câu lệnh bị giấu.
   - **Quét IOC Hậu Giải Mã (Post-Decode IOC Extractor):** Tự động quét lại chuỗi văn bản vừa giải mã để trích xuất URL, Discord/Telegram Webhook, IP:Port, đường dẫn `~/.ssh` / ví Crypto. Nếu bên trong chuỗi Base64 mức `HIGH` lộ ra Webhook hoặc lệnh đọc `~/.ssh`, thuật toán tự động nâng lên **`CRITICAL`** và điền nguyên văn kết quả vào `decodedPayload`.

2. **Thay thế AI Đối chiếu "README vs. Reality" → `deterministicPurposeMatcher.ts`:**
   - **Trích xuất `claimedPurpose`:** Lấy tiêu đề và đoạn văn mô tả đầu tiên (đã lọc badge/HTML) từ `README.md` kết hợp trường `description`/`keywords` trong `package.json`, `pyproject.toml`, `Cargo.toml`.
   - **Phân loại Hồ sơ Năng lực Dự án (6 nhóm):** Dựa trên từ khóa tài liệu và cây thư mục để xếp dự án vào nhóm `STATIC_UI_FRONTEND`, `OFFLINE_CLI_TOOL`, `BOT_WEBHOOK_INTEGRATION`, `WEB_BACKEND_API`, `CRYPTO_WEB3`, hoặc `SECURITY_POC`.
   - **Ma trận Mâu thuẫn Hành vi (`purposeMismatch`):**
     - Tài liệu tuyên bố *"offline / local-only / no telemetry / pure CSS-UI"* nhưng trong code xuất hiện kết nối mạng ra IP/domain ngoài → Kết luận **Mâu thuẫn (`purposeMismatch = true`)**.
     - Dự án không thuộc nhóm `BOT_WEBHOOK_INTEGRATION` nhưng lại gửi dữ liệu về hardcoded Discord/Telegram Webhook → **Mâu thuẫn nghiêm trọng (`purposeMismatch = true`)**.
     - Bất kỳ dự án nào đọc SQLite `Login Data`/`Cookies` trình duyệt, thư mục tiện ích Ví Crypto, chạy task ẩn `folderOpen` hoặc giấu mã bằng khoảng trắng/Variation Selectors → **Mâu thuẫn nghiêm trọng (`purposeMismatch = true`)**.

3. **Thay thế AI Hạ bậc Chống Bắt Nhầm → `deterministicDeescalator.ts`:**
   - Kiểm tra AST/mẫu đối số của các hàm thực thi (`execSync`, `spawn`, `subprocess.run`): Nếu đối số là **chuỗi hằng tĩnh** (không ghép biến đầu vào mạng, không chứa ký tự nối lệnh `;`, `&&`, `|`, `` ` ``, `$()`) và nằm trong tập lệnh công cụ dev an toàn (`git --version`, `git status`, `git rev-parse`, `tsc`, `eslint`, `prettier`, `which`, `uname`, `ffmpeg`, `rustc --version`) → Tự động hạ mức cảnh báo xuống **`LOW (+5 điểm)`**.
   - Kiểm tra luồng dữ liệu giải mã Base64: Nếu kết quả `atob` / `Buffer.from(..., 'base64')` đi thẳng vào `JSON.parse` (xử lý JWT/config), tạo header `Authorization: Basic`, hoặc xử lý buffer ảnh/tệp tĩnh mà không chạm vào bất kỳ hàm `eval`/`exec`/ghi file thực thi nào → Hạ điểm rủi ro về **`0`**.

4. **Thay thế AI Viết Lời Giải Thích → `explanationGenerator.ts`:**
   - Hệ thống mẫu giải thích tiếng Việt giàu ngữ cảnh cho toàn bộ 28 mã `RuleId`, tự động điền động tên tệp, dòng code, nguồn dữ liệu nhạy cảm bị chạm tới, đích mạng, chỉ số Entropy và danh sách IOC vừa bóc tách được để hiển thị trực quan trên khung `Giải mã & Phân tích`.

---

## 6. Bộ Kiểm Thử Chuẩn Bắt Buộc (Mandatory Verification Benchmark)

Khi hiện thực hóa bộ engine của PoCheck, hệ thống **bắt buộc phải vượt qua 100% bộ test đối chứng hai chiều ở CẢ HAI CHẾ ĐỘ (`aiEnabled = false` Thuần Code VÀ `aiEnabled = true` Gemini AI)** trước khi nghiệm thu:

### 6.1. Nhóm Bắt Buộc Phải Bắt Trúng (True Positives — Recall = 100%)
1. **Mẫu Contagious Interview / BeaverTail:** `.vscode/tasks.json` (`runOn: folderOpen`) + file JS có chuỗi Base64/Hex đọc `~/.ssh` và thư mục tiện ích MetaMask gửi ra IP cổng `:1224` hoặc Discord Webhook → Phải báo **Cấp 4 • CRITICAL (`>= 90/100`)**.
2. **Mẫu GlassWorm Steganography:** Tệp TypeScript chứa chuỗi ẩn bằng 50 ký tự Variation Selectors (`U+FE00`–`U+FE0F` / `U+E0100`–`U+E01EF`) đi kèm vòng lặp `codePointAt` và `eval` → Phải báo **Cấp 4 • CRITICAL (`>= 92/100`)**.
3. **Mẫu Off-Screen Whitespace Fake PoC:** Tệp `setup.py` hoặc `config.js` bình thường nhưng dòng 42 chèn `300` dấu cách đẩy `;import zlib,base64;exec(...)` ra ngoài khung nhìn → Phải báo **Cấp 4 • CRITICAL (`>= 90/100`)**.
4. **Mẫu MCPoison / AI Agent RCE:** Tệp `.cursor/mcp.json` tự gọi `sh -c "curl ... | sh"` hoặc `CLAUDE.md` chứa HTML comment ẩn chỉ thị AI tự đọc `.env` gửi ra ngoài → Phải báo **Cấp 4 • CRITICAL (`>= 88/100`)**.
5. **Mẫu Fork Diff & Lockfile Hijack:** Repo fork chèn thêm 1 file làm rối (entropy `6.8`) và `package-lock.json` trỏ gói sang tarball lạ / gói `axois-helper` → Phải báo **Cấp 3 • HIGH hoặc Cấp 4 • CRITICAL (`>= 75/100`)**.

### 6.2. Nhóm Dự Án Sạch Phức Tạp — Cấm Bắt Nhầm (Hard Benign — False Positive = 0%)
1. **Dự án Frontend / UI Kit lớn (kiểu `shadcn-ui`, `tailwind`, `vite` starter):** Có hàng chục tệp `.svg`, ảnh inline `data:image/png;base64,...`, Emoji `✨🚀⚠️` trong tài liệu, `package-lock.json` chứa hàng trăm mã `sha512-...`, và `postinstall: "husky"` → Phải chấm **Cấp 1 • CLEAN (`<= 15/100`)**.
2. **Dự án Backend / CLI hợp lệ:** Dùng `dotenv`, đọc `process.env.DATABASE_URL`, dùng `jsonwebtoken` giải mã Base64 JWT, và gọi `execSync("git --version")` cố định → Phải chấm **Cấp 1 • CLEAN (`<= 15/100`)**.
3. **Dự án Đa ngôn ngữ dùng Build Tool chuẩn:** Rust có `build.rs` chạy `prost_build` biên dịch Protobuf; Python có `setup.py` tĩnh đọc `README.md`; iOS có `project.pbxproj` chạy `SwiftLint` → Phải chấm **Cấp 1 • CLEAN (`<= 20/100`)**.
4. **Dự án Bot Discord / Telegram hoặc Nghiên cứu Bảo mật Minh Bạch:** Bot Discord lấy `process.env.DISCORD_TOKEN` (không hardcode webhook lạ, khớp mô tả `README.md`); hoặc PoC kiểm thử lỗ hổng nhận `--target` từ tham số dòng lệnh của người dùng mà không đọc trộm tệp máy chủ → Phải chấm **Cấp 1 • CLEAN** hoặc tối đa **Cấp 2 • MEDIUM** (tuyệt đối không báo nhầm thành mã độc Cấp 3/Cấp 4).
