# Hướng Dẫn Cắm `CodeGuard` Vào Dự Án Mới (Plug-and-Play Guideline)

> **Nguyên tắc thiết kế 80 / 20:**
> - **80% nằm sẵn trong binary `codeguard` (dùng chung mọi dự án):** Tree-sitter AST đa ngôn ngữ (`TS/TSX/JS/Vue/C#/Python/Go/PHP/Rust`), phát hiện deadcode (`orphan-file`, `unused-export`, `unused-private-fn`, `unused-import`), phát hiện duplicate block, tra cứu symbol tái sử dụng (`find_reuse`), chặn lộ secret & chặn tắt lint, hệ thống Baseline/Ratchet, giao thức MCP & Hooks cho Antigravity / Cursor / Claude Code / Git.
> - **20% là phần riêng từng dự án** (nằm trong `.codeguard.yml` và `.codeguard/rules/project-*.yml`): tên hằng số riêng của team (`AppPaths`, `PermissionCodes`, `MessageCodes`...), file mẫu chuẩn (`golden_examples`) và ngoại lệ có chủ đích.

---

## Bước 0 — Cài đặt mới hoàn toàn trên máy trắng (chỉ làm 1 lần/máy)

### 0.1. Chuẩn bị môi trường theo hệ điều hành

Vì `codeguard` biên dịch 7 Tree-sitter C/Rust grammar thành 1 binary duy nhất, máy mới cần có **Git** và **C compiler**:

- **macOS:**
  ```bash
  xcode-select --install
  ```
- **Ubuntu / Debian / WSL:**
  ```bash
  sudo apt update && sudo apt install -y build-essential git curl
  ```
- **Windows:** Cài **Git for Windows** và **Visual Studio Build Tools** (chọn workload *Desktop development with C++*).
- **Nếu repo GitHub ở chế độ Private:** đăng nhập GitHub trước trên máy mới bằng `gh auth login` (HTTPS) hoặc cấu hình SSH key.

### 0.2. Cài binary `codeguard` toàn cục vào `~/.cargo/bin/codeguard`

Chọn **1 trong 2 cách**:

**Cách A — Tự động hoàn toàn (tự cài Rust qua `rustup` nếu máy chưa có):**
```bash
git clone https://github.com/KirsiYin/code-guard.git
cd code-guard
bash install.sh --install-rust
```

**Cách B — Nếu máy mới đã có sẵn Rust:**
```bash
# Cài bản mới nhất trên nhánh main:
cargo install --git https://github.com/KirsiYin/code-guard.git --force

# Hoặc chốt đúng 1 phiên bản tag cụ thể (ví dụ v0.14.0):
# cargo install --git https://github.com/KirsiYin/code-guard.git --tag v0.14.0 --force
```

**Hoặc 1 lệnh duy nhất vừa cài binary vừa cắm luôn vào bất kỳ dự án nào** (từ thư mục vừa clone `code-guard`, tự `init` + cài plugin Antigravity/Cursor/Claude + tạo Git hook + chụp `baseline` Ratchet):
```bash
# Cắm vào dự án mới (Antigravity + Git hook + Ratchet Baseline) trong 1 lệnh:
bash install.sh --skip-build \
  --project /duong/dan/du-an-moi \
  --antigravity \
  --with-git-hook

# Nếu dự án dùng tiếng Việt i18n + chuẩn hóa Route/RBAC:
bash install.sh --skip-build \
  --project /duong/dan/du-an-moi \
  --antigravity --with-git-hook \
  --preset vi-i18n --preset rbac-routes
```
*(Hỗ trợ thêm cờ `--cursor` và `--claude` nếu bạn muốn cài luôn config cho Cursor hoặc Claude Code.)*

### 0.3. Cấu hình `PATH` & đảm bảo GUI IDE nhận lệnh `codeguard`

```bash
# Nếu mở terminal mới gõ `codeguard` báo command not found:
echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.zshrc   # hoặc ~/.bashrc
source ~/.zshrc

# Xác nhận đã cài thành công:
codeguard --version
```

> **Mẹo quan trọng cho macOS / Linux khi dùng GUI IDE (Antigravity / Cursor / VS Code):**
> Các ứng dụng GUI thường không nạp `~/.zshrc` nên đôi khi không thấy `~/.cargo/bin` trong `PATH`. Tạo 1 symlink vào `/usr/local/bin` để mọi IDE đều chạy được config portable (không cần `--absolute-paths`):
> ```bash
> sudo ln -sf "$HOME/.cargo/bin/codeguard" /usr/local/bin/codeguard
> ```

---

## Bước 1 — Cắm vào dự án mới trong 60 giây

Di chuyển vào thư mục gốc của **dự án mới** và chạy 3 lệnh:

### 1.1. Khởi tạo tự động (Auto-detect stack + sinh cấu hình)

```bash
# Dùng cho Antigravity (tự cài Plugin: MCP + Hooks + Rules)
codeguard init --antigravity --with-git-hook

# Nếu dự án dùng tiếng Việt i18n và/hoặc chuẩn hóa Route + RBAC Permission:
codeguard init --antigravity --with-git-hook --preset vi-i18n --preset rbac-routes
```

Lệnh này tự động:
- Nhận diện toàn bộ workspace trong repo (`ts-vue`, `ts-react`, `js-ts`, `dotnet`, `python`, `go`, `php`, `rust`).
- Tạo `.codeguard.yml` + bộ luật chung theo stack trong `.codeguard/rules/universal-*.yml`.
- Cài sẵn Plugin Antigravity tại `.agents/plugins/codeguard/` (`plugin.json`, `mcp_config.json`, `hooks.json`, `rules/AGENTS.md`).
- Sinh sẵn adapter cho Cursor / Claude Code / Git trong `.codeguard/adapters/`.

### 1.2. (Nếu dự án dùng ESLint preset từ `node_modules`) Đồng bộ cấu hình linter ngoài

```bash
codeguard sync-config
```
*(Tự động giải nén cấu hình cuối cùng của ESLint qua `npx eslint --print-config` vào `.codeguard/tool-config-cache.json` để hooks vẫn chạy `<5ms` mà khớp 100% ngưỡng của dự án. Các tool dạng tĩnh như `.eslintrc.json`, `biome.json`, `.jscpd.json`, `knip.json`, `pyproject.toml`, `clippy.toml`, `.golangci.yml`, `.editorconfig` được CodeGuard đọc tự động không cần chạy lệnh này.)*

### 1.3. Quét thử lần đầu để nhìn bằng mắt hiện trạng dự án

```bash
codeguard audit --format md
```

### 1.4. Khóa nợ cũ bằng Baseline (Bật chế độ Ratchet — bắt buộc với dự án đang chạy)

```bash
codeguard baseline
```

Từ lúc này:
- Lỗi cũ (legacy) được ghi vào `.codeguard/baseline.json` — **không chặn việc code tính năng mới**.
- Mọi hardcode / deadcode / bypass **MỚI phát sinh** sẽ bị chặn ngay lập tức.

---

## Bước 2 — CHỈ CẦN SỬA ĐÚNG 4 PHẦN RIÊNG CỦA DỰ ÁN

Đây là **toàn bộ phần 20%** bạn cần tùy chỉnh khi sang một dự án khác.

> **Mẹo nhanh (Tự động hóa Bước 2 bằng AI):** Thay vì tự viết tay 4 mục dưới đây, sau khi chạy `codeguard init --antigravity`, hãy mở AI Agent trong dự án mới và dán thẳng prompt mẫu sau:
>
> ```text
> Hãy khảo sát cấu trúc mã nguồn, quy ước code (AGENTS.md / README.md / docs nếu có) và các file chuẩn nhất của dự án này, sau đó cấu hình hoàn chỉnh CodeGuard cho dự án:
> 1. Cập nhật `golden_examples`, `reuse_roots`, `extra_checks` và `deadcode.entrypoints` (nếu có thư mục auto-load) trong `.codeguard.yml`.
> 2. Khai báo `templates:` (Template Blueprints cho các tầng chính như Controller, Service, View, Component với `golden_file`, `required_patterns`, `forbidden_patterns`, `max_lines`), `architecture.rules:` (luật ranh giới tầng `forbid_imports`), và `naming:` (`file_rules` + `symbol_rules`) trong `.codeguard.yml`.
> 3. Tạo file `.codeguard/rules/project-conventions.yml` (theo đúng schema của `.codeguard/rules/universal-*.yml`) để chặn các lỗi hardcode/quy ước đặc thù của dự án này (ví dụ: hardcode route, permission, gọi HTTP/axios trực tiếp thay vì apiClient, chuỗi i18n inline, magic status string...).
> 4. Chạy `codeguard audit --format md` để rà soát xem có rule nào báo nhầm (false positive) không, bổ sung `exclude_paths` / `not_pattern` cho sạch.
> 5. Chạy `codeguard baseline` để khóa mốc Ratchet cuối cùng và báo cáo tóm tắt những rule/template vừa tạo.
> ```
>
> *(Lưu ý: vì `.codeguard.yml` và `.codeguard/rules/**` thuộc `protected_paths` bị `PreToolUse` chặn AI tự ý sửa, hãy duyệt/cho phép chỉnh sửa hoặc tắt tạm hook khi onboard lần đầu.)*

Nếu muốn tự chỉnh thủ công, đây là chi tiết 4 mục:

### 2.1. Chỉ định `golden_examples` & `reuse_roots` trong `.codeguard.yml`

Mở `.codeguard.yml` ở gốc dự án, chọn **1–2 file chuẩn nhất của mỗi tầng** làm mẫu để AI bắt chước qua MCP `codeguard_context`:

```yaml
workspaces:
  - name: frontend
    root: app/frontend          # Đổi thành "." hoặc "web" tùy cấu trúc repo
    stack: ts-vue               # ts-vue | ts-react | js-ts | dotnet | python | go | php | rust
    golden_examples:
      view: src/views/admin/UsersView.vue
      store: src/stores/auth.ts
      component: src/components/atoms/AButton/AButton.vue
    reuse_roots:
      - src/components
      - src/composables
      - src/constants
      - src/utils
      - src/services
    extra_checks:
      - npm run lint            # Lệnh lint/typecheck sâu khi chạy `--deep`

  - name: backend
    root: app/backend
    stack: dotnet
    solution: MyProject.sln
    golden_examples:
      controller: src/MyApp.Api/Controllers/AuthController.cs
      service: src/MyApp.Application/Services/AuthService.cs
```

### 2.2. Khai báo ngoại lệ có chủ đích (nếu dự án cũ có) trong `.codeguard.yml`

Nếu dự án có những ngoại lệ hợp lệ (ví dụ: tắt cảnh báo EF raw SQL ở file Seeder, hoặc thư mục `legacy/` không cần kiểm tra):

```yaml
rules:
  enable_builtin_secrets: true
  enable_anti_bypass: true
  enable_anti_test_gaming: true      # Chặn .skip/.only + AST bắt test không có assertion / assertion nằm trong if-try
  enable_anti_escape_hatches: true   # AST bắt empty catch không comment, `as unknown as T`, so sánh secret bằng ==/===
  enable_historical_comments: false  # Bật true nếu muốn bắt comment tường thuật lịch sử refactor của AI
  # Cho phép ngoại lệ cụ thể thay vì tắt toàn bộ anti-bypass
  bypass_exclude_paths:
    - "**/Persistence/*Seeder*.cs"
  bypass_allow_pattern: "(EF1002|EF1003)"
  custom_dir: .codeguard/rules

architecture:
  check_import_cycles: true          # Bắt vòng lặp import runtime (bỏ qua TS `import type`)

complexity:
  enabled: true
  max_cc: 18                         # Ngưỡng Cyclomatic Complexity (tự kế thừa từ Oxlint/ESLint/Ruff/Clippy nếu có)
  max_nesting: 5
  max_fn_lines: 100
  max_params: 7
  max_file_lines: 400                # Tùy chọn: giới hạn số dòng/file (tự kế thừa từ Oxlint/ESLint `max-lines`)
  max_imports: 25                    # Tùy chọn: giới hạn số import/file (bắt God File)
  max_nested_callbacks: 3            # Tùy chọn: giới hạn độ sâu lồng callback
  dir_fanout: 25                     # Tùy chọn: giới hạn số file source trong 1 thư mục

duplicate:
  enabled: true
  mode: mild                         # strict (giống nguyên văn) | mild (mặc định, bắt cả Type-2 đổi tên biến) | weak
  min_lines: 8
  min_tokens: 35
  skip_vue_template: true            # Chỉ quét logic <script> trong file .vue (tránh nhiễu HTML)
  check_duplicate_helpers: true      # Bắt cả helper nhỏ 1-5 dòng trùng tên + số tham số ở >= 2 file
  exclude_paths: ["**/generated/**"]

deadcode:
  enabled: true
  production_only: true           # Code chỉ còn được gọi trong test vẫn bị báo dead
  check_unused_types: false       # Bật true nếu muốn bắt cả `export type/interface` thừa ở TS
  check_unnecessary_exports: false # Bật true để bắt hàm/const có `export` nhưng chỉ dùng nội bộ file
  check_unused_deps: true         # Bắt `unused-dependency` & `unlisted-dependency` trong package.json
  ignore_deps: []                 # Các gói load động không muốn bị báo unused/unlisted
```

### 2.2b. Kết hợp & Kế thừa Linter / Công cụ ngoài (ESLint, Biome, Ruff, Clippy, GolangCI, jscpd, knip, `.editorconfig`)

CodeGuard có **2 cơ chế bổ trợ nhau** để không bao giờ xung đột ngưỡng với linter sẵn có của dự án:

#### Cách 1 — Tự động kế thừa ngưỡng & ignore paths (`inherit_tool_configs`)

Đặt ở cấp gốc của `.codeguard.yml`:

```yaml
inherit_tool_configs: sync   # "sync" (mặc định) | "delegate" | "off"
```

- **`sync` (mặc định, khuyến nghị):** CodeGuard tự đọc ngưỡng (`max_cc`, `max_fn_lines`, `max_file_lines`, `max_nesting`, `max_params`, `min_lines`, `min_tokens`, `ignore_paths`, `entrypoints`, `ignore_deps`) và các rule đặt `"off"` từ linter sẵn có theo từng workspace để chặn nhanh `<20ms` ở `PreToolUse` / `PostToolUse` mà **không gây false positive**:
  - **JS/TS:** `.oxlintrc.json` / `.oxlintrc.jsonc`, `.eslintrc.json`/`.yml`, `eslint.config.{js,mjs,cjs,ts}`, `package.json#eslintConfig`, `.eslintignore`, `biome.json*`, `.jscpd.json`, `knip.json*`
  - **Python:** `pyproject.toml` (`[tool.ruff.lint.mccabe]`, `[tool.ruff.lint.pylint]`), `.flake8`, `setup.cfg`
  - **Rust:** `clippy.toml` / `.clippy.toml`
  - **Go:** `.golangci.yml` / `.golangci.yaml`
  - **C# / .NET:** `.editorconfig` (`dotnet_diagnostic.CA1502`, `IDE0005`...)
- **`delegate`:** Nếu workspace đã cấu hình linter gốc kiểm soát complexity hoặc `.jscpd.json`, CodeGuard **tự tắt bản nội bộ** của nhóm đó để tránh báo trùng 2 lần và nhường cho `extra_checks` chạy lúc `--deep`.
- **`off`:** Bỏ qua hoàn toàn config linter ngoài, chỉ dùng giá trị trong `.codeguard.yml`.

> **Khi dự án JS dùng `eslint.config.*` có `extends` / preset trong `node_modules`:**
> Chạy `codeguard sync-config` (1 lần sau khi cài hoặc mỗi khi sửa `eslint.config.*`). Lệnh sẽ nhờ chính ESLint xuất cấu hình cuối cùng (`npx --no-install eslint --print-config`) và cache vào `.codeguard/tool-config-cache.json` để hooks vẫn chạy tức thì.

#### Cách 2 — Gắn thêm lệnh linter / kiểm tra ngoài vào `extra_checks` (chạy khi `--deep`)

Mọi công cụ kiểm tra ngoài (ESLint, `vue-tsc`, `knip`, `jscpd`, `ruff`, `mypy`, `golangci-lint`, `cargo clippy`, `dotnet format`, `phpstan`...) đều có thể gắn thẳng vào `workspaces[].extra_checks` trong `.codeguard.yml`. Khi chạy `codeguard check --deep`, `codeguard audit --deep` hoặc MCP `codeguard_final_verify(deep: true)`, CodeGuard sẽ chạy tuần tự từng lệnh trong đúng thư mục workspace và gom lỗi vào báo cáo chung (`adapter.deep-check`):

```yaml
workspaces:
  - name: frontend
    root: app/frontend
    stack: ts-vue
    extra_checks:
      - npm run lint                       # ESLint + vue-tsc của dự án
      - npx --no-install knip --production # Tùy chọn: chạy kèm knip sâu cho plugin framework
      - npx --no-install jscpd src         # Tùy chọn: đối chiếu thêm jscpd

  - name: backend
    root: app/backend
    stack: dotnet
    solution: MyProject.sln
    extra_checks:
      - dotnet format --verify-no-changes

  - name: worker
    root: services/worker
    stack: python
    extra_checks:
      - ruff check .
      - mypy src

  - name: gateway
    root: services/gateway
    stack: go
    extra_checks:
      - golangci-lint run
```

*(Lưu ý bảo mật: `extra_checks` thực thi lệnh shell cục bộ khi có cờ `--deep`, chỉ chạy `--deep` trên các repository đáng tin cậy.)*

### 2.3. Tùy chỉnh luật quy ước riêng của dự án trong `.codeguard/rules/project-*.yml`

Mọi luật chung (`universal-*.yml`) **giữ nguyên không cần sửa**. Bạn chỉ cần chỉnh tên hằng số/quy ước riêng của dự án trong file `.codeguard/rules/project-*.yml`:

| Dự án dùng gì? | Chỗ cần đổi trong YAML |
|---|---|
| Tên object chứa Route (`AppPaths.*` hay `ROUTES.*`) | Đổi `not_pattern: '(ROUTES\.)'` và `reuse_hint` |
| Tên class/const chứa Permission (`PermissionCodes.*` hay `PERMS.*`) | Đổi `not_pattern: 'PERMS\.'` và `reuse_hint` |
| Dự án tiếng Anh (không cần bắt chuỗi tiếng Việt) | Không dùng `--preset vi-i18n` (hoặc xóa `project-vi-i18n.yml`) |
| Cấm gọi thẳng `axios` (bắt buộc qua `apiClient`) | Thêm 1 block rule 8 dòng (hoặc gọi MCP `codeguard_promote_rule`) |

**Mẫu thêm nhanh 1 luật riêng của dự án (`.codeguard/rules/project-custom.yml`):**

```yaml
rules:
  - id: project.fe.no-raw-axios
    severity: error
    category: convention
    languages: ["ts", "js", "vue"]
    exclude_paths: ["**/services/httpClient.ts", "**/*.spec.*"]
    pattern: '\baxios\.(get|post|put|delete|patch)\s*\('
    message: "Không gọi thẳng axios.* trong component/store."
    reuse_hint: "Dùng apiClient từ src/services/httpClient.ts."
```

### 2.4. Thêm Entrypoints đặc thù (chỉ khi thấy báo nhầm `orphan-file`)

Lõi `codeguard` đã **tự động thu thập external entrypoints** từ toàn bộ repo root (`Dockerfile*`, `docker-compose*.yml`, `.github/workflows/*.yml`, `.gitlab-ci.yml`, `Makefile`, `*.sh`, `package.json`, `pyproject.toml`, `Cargo.toml`, `composer.json`, và file có shebang `#!`) cùng hơn 35 pattern chuẩn (`*.config.*`, `*.d.ts`, `.storybook/**`, `main.*`, `App.*`, `Program.cs`, `*Controller.cs`, `views/**`, `pages/**`, `cmd/**`, `*.spec.*`...). Chỉ khi dự án có thư mục auto-load đặc thù khác (ví dụ `plugins/**`, `middleware/**`, `workers/**`), mới cần thêm vào `deadcode.entrypoints` trong `.codeguard.yml`:

```yaml
deadcode:
  entrypoints:
    - "**/plugins/**"
    - "**/workers/**"
```

### 2.5. (Khuyến nghị — v0.6.0) Khai báo Template Blueprints, Ranh Giới Kiến Trúc & Naming Conventions trong `.codeguard.yml`

Để **ép cứng mọi file mới** phải đúng khuôn mẫu từng tầng, đúng quy tắc đặt tên file/symbol và không import ngược tầng (tự động chặn ngay ở `PreToolUse` khi tạo file mới, `PostToolUse` sau khi sửa và `git pre-commit`):

```yaml
templates:
  - name: api-controller
    match_paths: ["**/Controllers/**/*Controller.cs"]
    golden_file: app/backend/src/MyApp.Api/Controllers/AuthController.cs
    max_lines: 300
    required_patterns:
      - pattern: '\[ApiController\]'
        message: "Controller bắt buộc có [ApiController]."
    forbidden_patterns:
      - pattern: '\bDbContext\b'
        message: "Controller không được inject trực tiếp DbContext — phải gọi qua Service."

architecture:
  rules:
    - id: arch.domain-pure
      from: ["**/Domain/**"]
      forbid_imports: ["Infrastructure", "Microsoft.EntityFrameworkCore"]
      message: "Tầng Domain phải độc lập, không được import Infrastructure/EF Core."
    - id: arch.atoms-pure
      from: ["**/components/atoms/**"]
      forbid_imports: ["@/stores", "@/services", "/molecules/", "/organisms/"]
      message: "Atom component không được import Store, Service hoặc Molecule/Organism."

naming:
  file_rules:
    - id: naming.vue-view-suffix
      paths: ["**/src/views/**/*.vue"]
      pattern: '^[A-Z][a-zA-Z0-9]*View\.vue$'
      message: "Vue View phải dùng PascalCase và kết thúc bằng View.vue (vd: OrdersView.vue)."
    - id: naming.composable-prefix
      paths: ["**/src/composables/**/*.ts"]
      exclude_paths: ["**/index.ts", "**/*.spec.ts"]
      pattern: '^use[A-Z][a-zA-Z0-9]*\.ts$'
      message: "Composable phải đặt tên dạng use*.ts (vd: useOrders.ts)."
  symbol_rules:
    # `codeguard init` đã tự tạo sẵn bộ mặc định theo stack (C# I*, TS/Py/Rust PascalCase/snake_case).
    # Bạn có thể mở rộng thêm quy ước riêng của team tại đây:
    - id: naming.cs.interface-i-prefix
      languages: ["cs"]
      kinds: ["interface"]
      pattern: '^I[A-Z][a-zA-Z0-9]*$'
      message: "C# interface bắt buộc bắt đầu bằng I + PascalCase (vd: IOrderService)."
```

Khi AI gọi `codeguard_context(target_path)`, CodeGuard tự trả về **AST outline + 60 dòng mẫu** của `golden_file`, checklist `required`/`forbidden`, ranh giới `architecture_boundaries`, quy tắc `naming_rules`, và các symbol tái sử dụng liên quan.

Sau khi chỉnh xong các mục trên, chạy lại `codeguard baseline` 1 lần để khóa mốc sạch mới!

---

## Bước 3 — Kích hoạt trên từng IDE / CLI

| Công cụ | Cách kích hoạt |
|---|---|
| **Antigravity** | Chỉ cần chạy `codeguard init --antigravity` → mở session mới (hoặc reload plugin `codeguard` trong Plugins Manager). Tự chạy cả **11 MCP tools (gồm `codeguard_batch`) + Hooks (`PreToolUse`, `PostToolUse` cho `edit_file\|write_file` & `run_command`, `Stop`) + Rule**. *(Nếu GUI IDE không nhận `PATH` tới `~/.cargo/bin`, chạy thêm cờ `--absolute-paths` và đừng commit file sinh ra chứa đường dẫn local.)* |
| **Cursor** | Copy `.codeguard/adapters/mcp.json` → `.cursor/mcp.json` và `.codeguard/adapters/cursor-hooks.json` → `.cursor/hooks.json`. |
| **Claude Code** | Copy `.codeguard/adapters/mcp.json` → `.mcp.json` và merge `.codeguard/adapters/claude-hooks.json` → `.claude/settings.json`. |
| **VS Code / Windsurf / Codex CLI** | Thêm block `mcpServers.codeguard` từ `.codeguard/adapters/mcp.json` vào cấu hình MCP của IDE/CLI. |
| **Git Hook (mọi IDE)** | Gọi `.githooks/codeguard-pre-commit.sh` trong `.githooks/pre-commit`. |

---

## Bước 4 — Quy trình sử dụng hằng ngày (Kiểm soát bằng mắt)

```bash
# 1. Trước khi giao AI làm hoặc khi muốn kiểm tra code mình vừa sửa:
codeguard check                 # Nhanh (<1s): kiểm tra chỉ các file git diff
codeguard check --deep          # Đầy đủ: chạy kèm vue-tsc / dotnet build / linter của stack

# 2. Soi nợ kỹ thuật từng mảng để lên kế hoạch dọn dần:
codeguard audit --category deadcode --path app/frontend
codeguard audit --category hardcode --path app/backend
codeguard audit --category duplicate

# 3. Tra cứu hàm/component, AST references (kèm hàm chứa), context & batch (mọi lệnh hỗ trợ --format json):
codeguard reuse Button --format json
codeguard reuse Permission --workspace backend
codeguard refs checkOrder --enclosing --format json
codeguard context src/views/OrdersView.vue --sections templates,boundaries,reuse
codeguard batch --stdin <<'EOF'
{"id":1,"op":"outline","args":{"file_path":"src/services/orderService.ts"}}
{"id":2,"op":"references","args":{"symbol_name":"checkOrder","include_enclosing_symbol":true}}
EOF

# 4. Khi dọn xong 1 mẻ nợ cũ, hạ mốc Baseline xuống (Ratchet 1 chiều):
codeguard baseline
```

### Vòng lặp Compound (Học từ lỗi review — `codeguard_promote_rule`)

Mỗi khi bạn review code bằng mắt và bắt được 1 lỗi quy ước mà AI hay lặp lại, bạn **không cần tự viết YAML**. Làm theo 3 bước:

1. **Nhắn trực tiếp trong chat với AI** (Antigravity / Cursor / Claude Code đã kết nối MCP `codeguard`):
   ```text
   Gọi codeguard_promote_rule để cấm gọi thẳng axios.(get|post|put|delete|patch) trong frontend (ts, vue), mức error, gợi ý dùng apiClient trong src/services/httpClient.ts.
   ```
   *(Hoặc đơn giản hơn: *"Lần sau đừng viết `new Date()` trực tiếp trong domain service mà phải dùng `IClock.UtcNow` — gọi `codeguard_promote_rule` khóa lỗi này thành rule giúp tôi."*)*

2. **CodeGuard tự động thực thi (không bị chặn bởi `protected_paths`):**
   - Kiểm tra hợp lệ regex `pattern` (và `not_pattern` nếu có), hỗ trợ luôn `include_paths`, `exclude_paths`, `vue_section`, rồi tự ghi/cập nhật rule vào `.codeguard/rules/promoted.yml`.
   - Xóa cache và **chạy dry-run quét ngay toàn bộ repo**, trả về tổng số vị trí đang dính (`existing_matches_in_repo`) kèm tối đa 15 mẫu (`sample_hits`) để bạn kiểm tra xem regex có bắt nhầm không.

3. **Xử lý sau khi promote:**
   - Nếu thấy regex bắt nhầm chỗ hợp lệ → mở `.codeguard/rules/promoted.yml` thêm `exclude_paths` hoặc `not_pattern` (hoặc bảo AI gọi lại `codeguard_promote_rule` với cùng `id` để ghi đè `pattern` chặt hơn).
   - Nếu repo cũ đang có sẵn vài chỗ dính nhưng chưa muốn sửa ngay → chạy `codeguard baseline` để khóa nợ cũ vào Ratchet; từ đó về sau **mọi lần AI viết mới vi phạm rule này đều bị `PostToolUse` hook chặn ngay lập tức**.

---

## Bước 5 — Nâng cấp phiên bản & Xử lý sự cố (Upgrade & Troubleshooting)

### 5.1. Cập nhật `codeguard` lên phiên bản mới nhất

```bash
# Cách 1: Nâng cấp trực tiếp từ GitHub bằng Cargo
cargo install --git https://github.com/KirsiYin/code-guard.git --force

# Cách 2: Nếu bạn đã clone repo code-guard về máy
cd /duong/dan/code-guard && git pull && bash install.sh

# Kiểm tra version sau khi nâng:
codeguard --version
```
*(Nếu đã tạo symlink `/usr/local/bin/codeguard -> ~/.cargo/bin/codeguard`, symlink tự trỏ sang bản mới mà không cần làm lại.)*

### 5.2. Xử lý các lỗi hay gặp khi cài trên máy mới

| Lỗi gặp phải | Nguyên nhân & Cách xử lý |
|---|---|
| `linker 'cc' not found` / lỗi compile `tree-sitter-*` | Thiếu C compiler. Chạy `xcode-select --install` (macOS), `sudo apt install build-essential` (Ubuntu/Debian), hoặc cài Visual Studio C++ Build Tools (Windows). |
| Terminal chạy được `codeguard`, nhưng **Antigravity / Cursor** báo không tìm thấy lệnh | GUI IDE không load `~/.zshrc`. Chạy `sudo ln -sf "$HOME/.cargo/bin/codeguard" /usr/local/bin/codeguard` (hoặc chạy `codeguard init --antigravity --absolute-paths` cho máy local). |
| `Repository not found` khi `git clone` / `cargo install` | Repo đang Private hoặc SSH đang dùng sai tài khoản GitHub. Chạy `gh auth login` (chọn HTTPS) hoặc kiểm tra `ssh -T git@github.com`. |
| AI không sửa được `.codeguard.yml` / `.codeguard/rules/*.yml` | Đúng thiết kế bảo vệ (`protected_paths` trong `PreToolUse`). Bạn tự sửa tay hoặc duyệt cho phép, hoặc dùng MCP `codeguard_promote_rule` để thêm rule vào `promoted.yml`. |
| Sau khi bật thêm rule mới (`complexity`, `templates`, `naming`) hoặc nâng từ `v0.9` lên `v0.11` bị báo nhiều lỗi cũ / duplicate mới | Chạy `codeguard baseline` 1 lần để khóa mốc Ratchet mới vào `.codeguard/baseline.json` (bản `v0.11` đổi duplicate sang AST token-hash); từ đó chỉ chặn lỗi **mới phát sinh**. |
| Dự án đã có `eslint.config.*` dùng preset ngoài (`extends` từ `node_modules`) nhưng CodeGuard chưa khớp ngưỡng | Chạy `codeguard sync-config` để giải nén và cache rule cuối cùng của ESLint vào `.codeguard/tool-config-cache.json` (hoặc đặt `inherit_tool_configs: delegate` nếu muốn giao hẳn cho `npm run lint` trong `extra_checks`). |
| Muốn chỉnh mức dùng CPU khi chạy `audit` / `serve` (máy dev 4 vCPU hoặc chạy full-core trên CI) | Mặc định CodeGuard giới hạn `(cores / 2).clamp(1, 4)` thread (máy 4 vCPU dùng 2 thread để chừa CPU cho IDE/LSP). Trên CI có thể đặt `CODEGUARD_THREADS=0` để dùng toàn bộ core, hoặc `CODEGUARD_THREADS=N` để chốt số thread cụ thể. |

---

## Ghi chú: Chia sẻ `codeguard` cho cả công ty / nhiều dự án

Repo `codeguard` hoàn toàn độc lập, không phụ thuộc vào bất kỳ dự án nào. Khi chia sẻ cho nhiều dự án/team:
1. Mỗi thành viên chỉ cần cài 1 lần toàn cục: `cargo install --git https://github.com/KirsiYin/code-guard.git` hoặc clone về chạy `bash install.sh --install-rust`.
2. Vào bất kỳ dự án nào chạy `codeguard init --antigravity` → chỉnh 4 mục ở Bước 2 → chạy `codeguard baseline` → xong!
3. Mặc định `codeguard init` sinh cấu hình **portable** (gọi `codeguard` qua `PATH`, không ghi cứng đường dẫn máy cá nhân) để có thể commit chia sẻ cho cả team. Nếu IDE GUI trên máy bạn không nạp `~/.cargo/bin` vào `PATH`, dùng `codeguard init --antigravity --absolute-paths` (và không commit đường dẫn máy cá nhân lên Git).
