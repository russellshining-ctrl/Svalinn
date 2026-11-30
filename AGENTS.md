# AGENTS.md — Open-Source Cross-Platform Rust EDR 開發指導規範

本文件為本專案之主要架構契約，供 OpenAI Codex 與所有貢獻者遵循。任何新增或修改程式碼前，必須先確認符合本文件規範，並在提交前通過「強制驗證指令」。

## 1. 專案目標與設計原則

本專案旨在以 Rust 建構開源（`MIT OR Apache-2.0` 雙授權）、可於 **Windows、Linux、macOS** 全平台編譯與執行的端點偵測與回應系統（EDR），具備三大自動化能力：

1. **CVE / CVSS 漏洞庫自動更新**：整合 [OSV.dev API](https://google.github.io/osv.dev/api/)、[NIST NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) 與 [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)，以 [Package URL (PURL / ECMA-427)](https://github.com/package-url/purl-spec) 與 CPE 雙軌索引比對本機軟體與專案鎖檔。
2. **病毒特徵與 IOC 自動更新**：使用 Rust 生態系的 [VirusTotal YARA-X](https://github.com/virustotal/yara-x) 進行檔案特徵掃描，並同步 [abuse.ch MalwareBazaar](https://bazaar.abuse.ch/api/) 與 [ThreatFox](https://threatfox.abuse.ch/api/) 之雜湊與網路 IOC（含過期淘汰機制）。
3. **GitHub 威脅情報自動分發與社群分享**：透過 GitHub Actions 排程建庫、驗證規則、產出 [ed25519-dalek](https://crates.io/crates/ed25519-dalek) 數位簽章並發佈至 GitHub Releases，供端點安全熱更新。

### 核心工程原則

- **80% 邏輯跨平台共用**：偵測引擎、SQLite 查詢、更新驗章、警報序列化一律放在跨平台 crate；OS 差異僅透過 Trait 與 `#[cfg(target_os = "...")]` 隔離。
- **零簽章門檻優先**：第一驗收階段（Milestone 1）必須以純 User-mode 的 [sysinfo](https://github.com/guillaumegomez/sysinfo) 與 [notify](https://github.com/notify-rs/notify) 實作通用感測器，確保三平台皆可直接 `cargo run` 執行，無需付費核心驅動憑證或 Apple Endpoint Security Entitlement。
- **零信任情報更新**：端點絕對不可直接載入未驗章的規則或資料庫；特別是 [YARA-X `Rules::deserialize`](https://docs.rs/yara-x/latest/yara_x/struct.Rules.html) 官方要求僅能反序列化受信任來源的二進位檔，簽章失敗時拒絕整個情報包；只有已驗章情報包內的編譯規則版本不符或不可用時，才從已驗章之 `.yar` 原始碼於本機編譯。

## 2. Cargo Workspace 目錄結構

所有程式碼必須嚴格遵守以下分層，不得跨越 crate 邊界引入循環依賴：

```text
open-rust-edr/
├── AGENTS.md
├── MILESTONE_1_WORKFLOW.md
├── M1_WORKFLOW_PROMPT.md
├── rust-toolchain.toml
├── Cargo.lock
├── docs/                            # 架構審查、契約與驗收證據
├── Cargo.toml                        # Workspace 根設定（resolver = "2"）
├── schema/
│   └── threat_intel.sql              # SQLite 唯讀威脅庫 Schema
├── crates/
│   ├── edr-core/                     # 統一 Event、Alert、Manifest、Trait 定義（零 I/O 依賴）
│   ├── edr-updater/                  # GitHub Releases 下載、Ed25519 驗章、防回滾、Atomic Swap
│   ├── edr-scanner/                  # SQLite CVE/CVSS/IOC 查詢 + YARA-X 檔案掃描引擎
│   ├── edr-sensor-generic/           # 跨平台通用感測器（sysinfo + notify）與軟體盤點器
│   ├── edr-intel-builder/            # CLI 建庫工具（抓取/解析情報 -> 建 SQLite -> 壓縮 -> Ed25519 簽章）
│   └── edr-agent/                    # 主執行檔（CLI 子指令：update / scan-file / scan-vuln / watch）
└── .github/workflows/
    ├── ci.yml                        # Windows / Linux / macOS 三平台矩陣測試與 clippy
    └── threat-intel-sync.yml         # 定時同步威脅情報並簽章發佈 GitHub Release
```

## 3. 核心 Trait 與資料契約（`edr-core`）

Codex 實作 `edr-core` 時必須提供以下穩定介面（可擴充欄位，不可破壞既有型別語意）：

- `TelemetryEvent` enum：至少涵蓋 `FileCreated { path, sha256 }`、`FileModified { path, sha256 }`、`ProcessStarted { pid, ppid, name, exe_path, cmdline }`。
- `InstalledPackage` struct：包含 `target_os`、`ecosystem`（可選）、`package_name`、`vendor`（可選）、`product`（可選）、`version`、`version_scheme`、`source_path`（例如 `Cargo.lock`、Registry、`dpkg`）。
- `Alert` struct：包含 `alert_id`（UUID）、`timestamp`（RFC 3339）、`category`（`YaraMatch` | `IocHit` | `Vulnerability`）、`severity`、`title`、`details_json`、`references`。
- `trait TelemetrySensor: Send + Sync`：提供 `async fn start(&self, tx: tokio::sync::mpsc::Sender<TelemetryEvent>) -> anyhow::Result<()>`。
- `trait InventoryCollector: Send + Sync`：提供 `fn collect(&self) -> anyhow::Result<Vec<InstalledPackage>>`。

## 4. SQLite Schema 與 `manifest.json` 強制規範

### SQLite 資料表（`schema/threat_intel.sql`）

必須完整實作以下五張表與對應複合索引，端點開啟時一律設為唯讀（`SQLITE_OPEN_READ_ONLY`）：

| 資料表 | 用途 | 關鍵索引 / 約束 |
| :--- | :--- | :--- |
| `db_meta` | 紀錄 `schema_version`、`sequence`、`built_at` 與統計數據 | `WITHOUT ROWID`，`key` 為主鍵 |
| `vulnerabilities` | 儲存 `vuln_id`、`cve_id`、`cvss_v4_score`、`cvss_v3_score`、`severity`、`is_kev`、`kev_due_date` | `idx_vuln_cve`、`idx_vuln_kev` |
| `vuln_affected` | 儲存 PURL（`ecosystem`, `package_name`）與 CPE（`cpe_vendor`, `cpe_product`）及版本區間（`introduced`, `fixed`, `last_affected`） | `idx_affected_purl`、`idx_affected_cpe` |
| `iocs` | 儲存 `ioc_type`（`sha256`/`imphash`/`domain`/`ip`/`url`）、按 IOC 類型正規化 `value`（URL 路徑不得盲目轉小寫）、`confidence`、`expires_at` | `WITHOUT ROWID`，複合主鍵 `(ioc_type, value)` |
| `yara_rules_meta` | 儲存 `rule_name`、`namespace`、`severity`、`malware_family`、`mitre_attack`、`enabled` | `WITHOUT ROWID`，`(namespace, rule_name)` 為複合主鍵 |

### `manifest.json` 與驗章流程（`edr-updater`）

1. 遠端必須同時提供 `manifest.json` 與獨立簽章檔 `manifest.json.sig`（對 `manifest.json` 原始位元組進行 Ed25519 簽章）。
2. `edr-updater` 必須依序執行以下檢查，任一步驟失敗即中止更新並保留舊版檔案：
   - 使用內嵌或指定公鑰以 `ed25519-dalek` 驗證 `manifest.json.sig`。
   - 解析 JSON，檢查 `manifest_version == 1` 且 `schema_version` 相容。
   - 防回滾檢查：`manifest.sequence` 必須嚴格大於本機 `state.json` 紀錄之 `last_sequence`。
   - 過期檢查：系統當前 UTC 時間必須早於 `manifest.expires_at`。
   - 下載 `threat_intel.sqlite.zst` 與 `yara_rules.tar.zst` 至暫存目錄，驗證 SHA-256 與 `manifest.json` 完全一致後解壓，在同一檔案系統的 staging 目錄完成解壓、SQLite 完整性及規則編譯驗證，再提交完整版本化情報包。
3. YARA-X 載入規則：僅當 `yara_compiled` 存在、SHA-256 驗證通過且 `manifest.yara_x_version` 與本機編譯期 `yara-x` 版本完全相同時才允許反序列化；否則一律解壓 `yara_rules.tar.zst` 於本機編譯並快取。

## 5. 安全性、品質與測試鐵律

- **禁止不必要 `unsafe`**：`edr-core`、`edr-updater`、`edr-scanner`、`edr-intel-builder` 頂層必須加上 `#![forbid(unsafe_code)]`。
- **禁止測試依賴外網**：所有 `cargo test` 單元與整合測試必須使用本地 Fixture（Mock JSON、臨時 Ed25519 金鑰對、測試用 SQLite 與無害測試 YARA 規則），不可在 `cargo test` 中呼叫真實外部 API。
- **外部情報源速率與認證**：`edr-intel-builder` 呼叫 [abuse.ch](https://auth.abuse.ch/) API 時必須從環境變數 `ABUSECH_AUTH_KEY` 讀取並以 HTTP Header `Auth-Key` 傳遞（不得寫入 URL 或印進日誌）；呼叫 [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) 時從 `NVD_API_KEY` 讀取並實作有界指數退避重試及速率限制。
- **誤報與掃描上限防護**：`yara-x` 掃描單一檔案必須設定檔案大小上限（預設 50 MB）與單檔掃描超時，避免大型二進位檔或病理規則拖垮系統。

## 6. 強制驗證指令（每次任務結束前必跑）

Codex 完成任何程式碼子任務後，必須依序執行以下指令並確認全數通過，方可回報完成。Task 0.0 尚無 workspace 時標記 NOT APPLICABLE：

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```


## 7. M1 安全邊界與工程補充（強制）

### 7.1 工具鏈與驗證證據
- Task 0.0 先查核現有 repository、Rust stable、主要依賴 MSRV、平台支援、授權及 API；不要假定 Rust 1.82 可用。以實測相容版本建立 `rust-toolchain.toml`，提交 `Cargo.lock`，CI 使用 `--locked`。不要自行降低依賴安全要求。
- Task 1.1 起即建立 Windows/Linux/macOS CI。沒有實際 runner 結果時標記 `UNVERIFIED`；不得以本地編譯代替跨平台驗證。
- 每一 Task 留下改動、測試命令及結果、風險、未驗證事項與退出門檻證據；若有失敗則回報 `BLOCKED`。不得以忽略測試、放寬 lint、假資料冒充線上結果取得通過。

### 7.2 Manifest 與完整版本提交
- 在 Task 0.0 定義 manifest JSON Schema、artifact entry、簽章及 key 編碼、時間格式、序號型別、長度限制、必需 artifact、錯誤代碼和相容性；同步更新 builder/updater 測試。拒絕重複欄位、無效路徑、未知必需格式及超限資料。
- 安裝目錄採 `versions/<sequence>/` 與單一權威 `state.json`（active version 和 last_sequence 同一提交記錄）。完整版本通過簽章、大小、SHA-256、安全解壓、SQLite schema/sequence/integrity 及 YARA 編譯後才發布；讀取端固定一個版本快照。不能分別替換 DB、規則和序號。明確驗證 Windows 與 POSIX 的替換語意及耐久性；使用鎖防並行更新，處理中斷、重啟、未提交版本與舊版讀者；未證實崩潰恢復前不可宣稱安全熱更新。
- 拒絕 tar 路徑穿越、絕對路徑、符號/硬連結及特殊檔案；限制下載、解壓總量、檔案數、單檔大小及處理時間。遠端更新限 HTTPS，限制重新導向及來源；本地 fixture 仍須驗章。
- 簽章錯誤不得 fallback。防回滾測試使用**有效簽章的舊序號包**。公鑰來自可信配置，不得從待驗章的 feed 自動取得信任。正式簽章私鑰只供受信任發布流程；測試使用臨時金鑰。記錄時鐘錯誤與本地狀態遺失風險；M1 不承諾抵抗已取得管理員權限的攻擊者。

### 7.3 情報與版本語意
- 保留來源、取得時間、授權、原始識別碼與資料品質；不得將無授權資料公開再分發。MalwareBazaar/ThreatFox 的 IOC 情報不等同於 YARA 規則授權；另設合法規則來源。
- PURL/CPE 配對須處理生態、版本語意及來源差異。OSV 的 SEMVER、ECOSYSTEM、GIT 範圍、明確 versions 與別名不得盲目混用；NVD CPE 的 inclusive/exclusive bounds、條件配置及產品識別不得簡化成萬用 SemVer。M1 明確列出支援的子集；不支援或資料不足回傳 `unknown` / `unsupported` 並保留理由，不得當作無漏洞。CVSS 缺值不得填零冒充實際分數。
- 新增可擴充欄位時須維持既有資料契約；必要破壞性 schema 變更先提案與遷移測試。未經確認不自行新增產品範圍。

### 7.4 感測、隱私與驗收
- M1 為 detection-only CLI MVP：不得宣稱能阻止勒索、隔離、完整網路 IOC 監控、無漏報或防篡改。domain/IP IOC 可入庫，但缺乏對應遙測時須清楚標示未覆蓋。
- `watch` 限指定目錄；處理事件合併、檔案未寫完、刪除、權限錯誤、有界佇列與可觀測事件遺失。程序輪詢可能漏掉短命程序；以可重現測試量度，不承諾無漏報。JSONL 不預設寫入完整命令列、敏感檔案內容或金鑰；提供必要的敏感資料遮蔽。
- 所有自動化驗收使用無害 fixture、自製測試特徵、EICAR（可選）及正常檔案活動；只量度偵測延遲、漏報、誤報、資源及警報持久性。不得取得、執行或散布真實惡意樣本；真實樣本的專業評估不屬 M1/Codex 任務。不得部署至學校或其他生產環境。
- M1 完成前須安排獨立 Review（特別是 updater、版本比對及情報發布權限）。Review 結果記入驗收報告，未執行則標記 `UNVERIFIED`。

### 7.5 Git 與發布
- 不覆寫既有工作；不得擅自 push、merge、tag、建立正式 Release 或改動 Secrets。每階段由使用者批准後提交或合併。PR 工作流程無正式簽章金鑰，發布工作流程需最小權限、受信任 ref、互斥及人工批准；先以測試資料與 staging 發布驗證。禁止將金鑰印入日誌。
