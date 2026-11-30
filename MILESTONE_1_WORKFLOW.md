# Milestone 1 — Codex 開發工作流程與驗收指南

**工程：open-rust-edr｜目標：跨平台 Rust 端點偵測 MVP｜狀態：規劃／待實測**

本文件配合 `AGENTS.md` 使用。六個 crate、五張主要 SQLite 表、Ed25519 簽章、YARA-X、IOC/CVE、GitHub 分發與三平台目標均沿用原有設計；本版拆分工作並增加安全驗收。`M1_WORKFLOW_PROMPT.md` 為首次啟動 Codex 的指令。

## 1. M1 範圍與非目標

- `edr-intel-builder`：OSV、NVD、CISA KEV、MalwareBazaar、ThreatFox 情報整合；合法 YARA 規則；SQLite/zstd/Ed25519 情報包。
- `edr-updater`：HTTPS 或本地 fixture 更新、驗章、過期/防回滾、完整版本提交及故障恢復。
- `edr-scanner`：SHA-256 IOC、YARA-X 及明確支援的 PURL/CPE 漏洞版本比對。
- `edr-sensor-generic`：notify、sysinfo、三平台有限軟件盤點；`edr-agent`：update、scan-file、scan-vuln、watch 及 JSONL。
- GitHub Actions 三平台 CI、受信任的情報同步與發布、README 及驗收紀錄。
- M1 不包含 ETW、eBPF、macOS Endpoint Security、主動阻斷、隔離、自我防護、完整網路監控及正式生產部署；不取得或執行真實惡意軟件。

## 2. 環境準備與操作規則

將三份 MD 放在 repository 根目錄。若已存在程式碼，先讀取並保留，不得重新初始化覆寫。準備 Git、Rust stable、rustfmt、clippy；實際相容版本由 Task 0.0 決定。授權沿用 MIT OR Apache-2.0，第三方情報與規則獨立核查。

離線任務不需正式 API Key 或簽章私鑰；測試以臨時金鑰進行。只有獲批准的發布階段才使用 GitHub Secrets `NVD_API_KEY`、`ABUSECH_AUTH_KEY`、`FEED_SIGNING_PRIVATE_KEY`。金鑰不提交、不列印。

每次只派發一個 Task；完成後停止、報告、由人類驗收。已完成階段需核查證據，不可盲目重做。所有程式碼任務必跑：

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

Task 0.0 若尚無 workspace，記錄指令 `NOT APPLICABLE`，不得宣稱 PASS。CI 結果尚未取得標記 `UNVERIFIED`。新增鎖檔時先正常解析依賴並提交；其後使用 `--locked`。不可刪除原有測試、停用 lint 或捏造執行結果。

## 3. 分階段任務

### Task 0.0 — Preflight Architecture Review

**Codex 任務：** 閱讀 AGENTS、工作流程及現有 repo，檢查版本、依賴 MSRV、API、授權、平台支援、sandbox 網絡、規範衝突。提出 manifest schema 與欄位契約、版本化提交/恢復設計、PURL/CPE 支援矩陣、CI/Secrets 權限、測試分層。確認是否存在既有試驗版本及已完成的任務。寫入 `docs/ARCHITECTURE_REVIEW.md`；不得開發功能或自動改架構契約。

**退出門檻：** 文件列出證據、未確認事項、阻塞項、提議修改及實際可測的標準；人類批准才進入 1.1。

### Task 1.1 — Workspace、Core、Schema 與早期 CI

建立或核查六個 crate、Cargo workspace、工具鏈/鎖檔、MIT/Apache-2.0 檔案；實作 `TelemetryEvent`、`InstalledPackage`、`Alert`、`Manifest`、`ArtifactEntry` 及兩個 Trait。依已批准契約建立 `schema/threat_intel.sql`、manifest JSON Schema 與五張表/索引。測試序列化、反序列化、schema、索引與資料約束。建立 `.github/workflows/ci.yml`，push/PR 三平台 matrix 執行三項強制檢查。

**退出門檻：** 本機測試全綠、三平台 CI 有真實結果；尚未取得 runner 結果不得宣稱三平台通過。

### Task 1.2 — Secure Updater

實作 `edr-updater`：原始 manifest bytes 驗章、schema/時間/序號限制、HTTPS/本地 fixture 來源、artifact 大小與 SHA-256、安全解壓、SQLite 驗證、YARA 規則預驗證。版本化 staging + 單一權威提交記錄、更新鎖、讀者快照、故障恢復。測試有效更新、簽章錯誤、有效簽章舊序號、過期、hash 錯誤、無效 schema、解壓限額/不安全路徑、並行與中斷恢復。

**退出門檻：** 所有負面案例拒絕更新；既有可信版本及序號不變；重啟後狀態一致。未證實的平台耐久性需記錄。

### Task 1.3a — IOC / YARA-X Scanner

唯讀 SQLite，載入未過期 SHA-256 IOC；domain IOC 可入庫/查詢，但不得宣稱已有網路感測。使用已驗章 `.yar` 編譯規則；若提供預編譯規則，必須驗證版本、hash 與信任鏈。預設 50 MB 單檔上限、有界掃描時間、可觀測失敗。依 namespace/rule name 匹配 metadata 及 Alert。

**退出門檻：** 無害測試檔案可同時觸發 IOC/YARA，負例不觸發，超限、錯誤規則、過期 IOC 有預期結果。

### Task 1.3b — CVE/CVSS/KEV Matching

依已批准 PURL/CPE 支援矩陣處理生態版本比較、introduced/fixed/last_affected、明確版本列表與邊界。不能判斷的 GIT、CPE 條件或其他版本語意回傳 unknown/unsupported，不當作安全。保留來源與 CVSS 缺值。建立受影響、已修復、邊界、名稱衝突與未知案例 fixture。

**退出門檻：** 每個已宣稱支援的版本語意均有正反測試，未知案例清楚可見。

### Task 1.4a — Offline Intelligence Builder

實作 `edr-intel-builder keygen` 與 `build --fixture-dir`：解析 mock OSV/NVD/KEV/abuse.ch、合法無害 YARA fixture、SQLite、zstd、manifest 與簽章。正式外部 API 留待 Task 1.5。序號由受控輸入/發布狀態產生，不依賴可能回退的本機時間。生成測試包可由 updater 驗章、scanner 掃描。

**退出門檻：** 完全離線端對端情報包測試通過；無正式私鑰、無真實惡意樣本。

### Task 1.4b — Generic Sensor & Inventory

notify 監控指定目錄、sysinfo 輪詢程序；有界事件佇列、檔案寫入穩定性、權限錯誤、事件遺失計數、停止及資源釋放。Inventory 至少涵蓋 Cargo.lock、package-lock.json，以及 Windows Registry、Linux dpkg status、macOS Applications Info.plist；不支援或權限不足應回報。避免記錄敏感命令列。

**退出門檻：** 可重現檔案/程序事件與軟件盤點 fixture；各平台實測與已知漏報限制有紀錄。

### Task 1.4c — Agent CLI & Local E2E

使用 clap 實作 `update`、`scan-file <PATH>`、`scan-vuln [DIR]`、`watch <DIR>`，終端摘要與 `--jsonl <FILE>`；定義退出碼、錯誤處理、掃描狀態及版本切換。端對端測試：fixture builder → 簽章包 → updater → scan-file / scan-vuln / watch → JSONL。README 說明編譯、使用、限制。

**退出門檻：** 完整離線閉環可執行、JSONL 可解析，測試事件與警報可對應；M1-Offline MVP 候選，不等同完整 M1。

### Task 1.5 — Online Feed & GitHub Release

在獲批准及授權查核後，實作 `build --online` 的 OSV/NVD/CISA KEV/MalwareBazaar/ThreatFox adapters，來源 metadata、分頁/增量、超時、速率限制、重試、失敗處理、去重與過期淘汰。合法 YARA 規則另行管理，未授權情報不得發布。建立 `.github/workflows/threat-intel-sync.yml`（workflow_dispatch、每 6 小時 cron），受信任 ref、最小權限、concurrency、受保護 signing job；產出簽章包、FEED_SUMMARY.md 和不可任意覆寫的版本發布。CI 增加批准後的 tag v* 三平台 binary 打包。

**退出門檻：** 離線 fixtures 全綠；真實 API 和 staging release 需實際驗證；正式發布須人類批准。若未取得金鑰、授權或 CI 權限，明列 BLOCKED，不以 mock 冒充完成。

### Task 1.6 — Independent Security Review & VM Acceptance

獨立審查 updater 原子提交、信任模型、版本匹配、發布權限與資料授權；修復需另開明確任務。使用專用測試 VM，安裝候選 binary 並進行無害 fixture、EICAR（可選）及正常檔案活動測試。量度偵測延遲、事件遺失、誤報、CPU/RAM/磁碟、Agent 崩潰與 JSONL 持久性。觀察重啟、更新失敗及資源受限情境。不得下載、執行、散布真實惡意樣本；不修改現有防毒安全設定以取得成功結果。VM 驗收是 detection validation，非阻斷能力驗收。

**退出門檻：** `docs/M1_ACCEPTANCE_REPORT.md` 列出各項證據、實際平台、測試樣本類別、測試條件、未通過項及剩餘風險；關鍵安全缺陷未解不得標記 M1 通過。

## 4. 最終驗收 Gate

| 項目 | 通過證據 |
|---|---|
| 程式品質 | fmt、clippy、test 實際通過 |
| 安全更新 | 正負例、完整版本提交、中斷恢復與並行測試 |
| IOC/YARA | 無害 fixture 命中與未命中；超時/限額可觀測 |
| 偵測延遲 | 受控小檔案 fixture 的 watch 警報目標 ≤1 秒；報告測試條件、樣本數及實測分布，非所有事件保證 |
| CVE/CVSS/KEV | 支援範圍正負例、未知語意、缺值與來源正確 |
| 平台 | Windows、Linux、macOS 真實 CI 結果及各自實機/VM 驗證狀態 |
| 離線 E2E | builder → update → scan/watch → JSONL 完整證據 |
| 線上同步 | API 與授權確認、staging 發布、端點驗章更新 |
| 安全審查 | 獨立 Review、重大缺陷修復與回歸測試 |
| VM 驗收 | 安全測試紀錄、效能基線、限制及失敗項 |

只有所有必需 Gate 實際通過且人類批准才宣告 M1 完成。若僅完成離線驗收，標記 `M1-Offline MVP`。M2 再評估 Windows ETW / Linux eBPF / macOS Endpoint Security 深度感測。

## 5. 每個 Task 的回報格式

- Task / 狀態：PASS、FAIL、BLOCKED、UNVERIFIED 或 NOT APPLICABLE（逐項列出）。
- 變更檔案、架構決策及原因；與 AGENTS 的任何偏差。
- 實際執行命令、退出碼、測試摘要、CI 證據。
- 尚未驗證或失敗項、已知限制、安全風險。
- 本 Task 退出門檻逐項核對；建議下一 Task（不自動執行）。
