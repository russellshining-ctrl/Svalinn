# M1 平台證據表

本表定義 CLI 候選版的支援範圍；[詳細驗收紀錄](docs/M1_ACCEPTANCE_REPORT.md) 保留歷史結果。測試必須對應候選版本。分級是目標，不是簽核。

| 平台 | 目標 | 已驗證（產品 9320b5d） | 封板所需證據 |
|---|---|---|---|
| Windows x86_64 | Tier 1：原生雲端 CI | 三平台 CI；開發機寫入後隔離與還原 | 保留版本、架構、解包 E2E、Registry 盤點、負載紀錄。以 Windows hosted runner 為準；不要求專用 VM。 |
| Linux x86_64 | Tier 1：原生雲端 CI | 三平台 CI；離線 Ubuntu VMware 客體驗過限資源隔離、雜湊還原與 OS 重啟 | 以 Linux hosted runner 為準；既有專用客體紀錄僅作補充。 |
| macOS arm64 | Tier 2：原生雲端 CI，不要求購買或提供實體 Mac | Darwin 25.6.0 arm64；下列第 1–3 項通過，第 4 項未驗證 | 尚缺同版受保護 staging 正向驗章安裝；未經實體桌面互動驗證，歡迎社群回報。 |

## 三平台乾淨環境的範圍

以同一候選版本的 PR 矩陣或手動執行為準，保留 SHA、run/job、架構及退出結果。Windows Sandbox 與本機標準帳戶測試可選，不是封板條件。Runner 預裝開發工具；不能據此聲稱在沒有 Rust／Python 的 Windows 桌面通過，亦不能把預設身分視為低權限帳戶。現行 contracts 工作使用 debug 組建，不是 release 組建證據。
未做斷電或核心崩潰注入；程序重啟不等於作業系統重啟。三平台 CI 不取代獨立審查或受保護 staging 的正式驗章證據。

## macOS 的四項門檻

1. 保留 Actions run、job、checkout SHA、系統版本與原生架構輸出（須為 arm64），以及 fmt、Clippy（warnings denied）、workspace tests 和 build 的退出狀態。
2. 從原生 ZIP 解包、核對清單與雜湊，再執行 postwrite_e2e、process_e2e 和 monitor_restart。須覆蓋寫入後偵測、隔離、拒絕覆寫、還原內容一致與監控程序重啟。這不是 OS 重啟測試。
3. 保留原生 Rust 測試 native_bundle_version_and_denied_read 的通過紀錄：在臨時 .app 實際讀取 Info.plist，然後拒絕讀取，要求回傳錯誤而不是當作完整盤點。解包後另外執行 macos_inventory.py，唯讀比對 /Applications 與獨立 plistlib 結果。不得改變系統目錄權限。
4. 受保護 staging 核准後，保留 macOS endpoint job 的 tag、commit、run、全新 store 上 github-release: 成功驗章安裝及 marker 雙命中。該工作只有 contents:read，使用獨立 pin，不持有簽章私鑰。既有本機 feed、模擬 API 或 Linux endpoint 成功不能充抵此項。目前未有此正例。

Tier 2 不涵蓋 GUI、Full Disk Access 對話框、Endpoint Security、斷電或實體桌面長期運行。提升本分級不等於獨立審查、情報發布權利或 release 核准。維持 private，不因本分級自動公開、建立 release 或降低 PR 必要檢查。
