# M1 Workflow Prompt — Codex 啟動指令

將以下指令貼入已開啟 `open-rust-edr` repository 的 Codex。根目錄需有 `AGENTS.md` 與 `MILESTONE_1_WORKFLOW.md`。適用於新工程或已有試驗版本的 repository。

---

你是本專案的 Senior Rust Engineer / Security Engineer。目標是按照 repository 根目錄的 `AGENTS.md` 及 `MILESTONE_1_WORKFLOW.md`，建立可驗收、跨平台、開源的 Rust 端點偵測 MVP（Milestone 1）。

## 本次只執行 Task 0.0 — Preflight Architecture Review

1. 完整閱讀上述兩份文件，檢查 repository、Git 狀態、既有程式碼及測試。保留現有試驗版本和使用者的未提交變更，不得盲目重新初始化。
2. 檢查 Rust、Cargo、rustfmt、clippy、依賴 API/MSRV、三平台相容性、授權、必要網絡權限與目前可執行的測試。以實際證據判斷，不假設任何特定工具鏈版本可用。
3. 審查 manifest/SQLite 資料契約、Ed25519 信任模型、防回滾、版本化提交、跨平台原子性、崩潰恢復、安全解壓及 YARA 規則載入。提出明確契約與驗收方案。
4. 審查 OSV/NVD/CISA KEV/MalwareBazaar/ThreatFox 的資料模型、來源授權、速率限制、PURL/CPE 與版本比較；列出 M1 可支援範圍、不支援情況及 unknown 表示方式。
5. 審查六個 crate 的依賴邊界、Task 1.1–1.6 的執行順序、早期 CI、發布權限與 Secrets 隔離。若已有試驗版本，根據實際證據標記各 Task 的完成度，避免重複開發。
6. 定義離線 E2E 與測試 VM 的安全驗收方案，僅使用無害 fixture、自製特徵與正常活動；EICAR 可選。偵測與阻斷必須區分。
7. 將結果寫入 `docs/ARCHITECTURE_REVIEW.md`，包括發現、嚴重程度、證據、建議修訂、需人類決策項、阻塞項及明確下一步。不要直接修改架構契約或實作功能。

## 強制約束

- 不擅自改變原有六 crate 架構、安全條件或 M1 範圍；如有矛盾先提出修訂。
- 禁止為取得綠燈而刪除測試、忽略錯誤、降低 lint 或捏造證據。
- 未經實測的事項標記 `UNVERIFIED`；不能執行的事項標記 `BLOCKED` 並解釋原因。缺少 workspace 的測試指令標記 `NOT APPLICABLE`。
- 不下載、執行、散布真實惡意軟件，不更改防毒安全設定，不使用生產或學校環境做試驗。
- 不寫入、索取或輸出正式私鑰、API Key、Secrets；離線測試只使用臨時金鑰。
- 不擅自 commit、push、merge、tag、發布 Release 或變更 GitHub 設定。

## 完成時

回報架構審查檔案位置、實際執行命令與結果、現有進度、主要風險、未驗證項及需人類批准的決策。完成 Task 0.0 後停止，不自動進入 Task 1.1。

---

## 後續每階段通用 Prompt

在審查並批准上一階段後，將下列指令的 `TASK_ID` 替換成工作流程中的單一 Task 編號（例如 `1.1`），再貼給 Codex：

> 請完整閱讀 AGENTS.md、MILESTONE_1_WORKFLOW.md、docs/ARCHITECTURE_REVIEW.md 及上一 Task 的實際驗收證據。只執行 Task TASK_ID，先檢查前置 Gate；若未通過或有規範衝突則停止並回報。保留現有工作，依本 Task 實作與測試，執行 cargo fmt --all -- --check、cargo clippy --locked --workspace --all-targets -- -D warnings、cargo test --locked --workspace。檢查可取得的三平台 CI 結果；未實測標記 UNVERIFIED。按照工作流程第 5 節逐項回報，將證據記入 docs/ 下的 Task 報告，不自動 commit、push、發布或開始下一 Task。若有阻塞，列出最小可行修正方案並停止。待我批准後再推進。
