# Svalinn Task 1.4a — 離線情報建庫

前置：Task 1.3b 的 Windows Gate 已通過。本輪只處理離線 fixture，不連線抓情報，不讀取正式憑證，不發布 Release。

## 可重跑的入口

工作目錄為 repository 根。先建立僅限目前使用者讀寫的測試父目錄；以下的 keys 與 feed 必須是尚不存在的目的目錄。Windows 的金鑰權限繼承父目錄 ACL。fixture.seed 只用於測試，不得提交或傳給端點。

```text
cargo run --locked -p edr-intel-builder -- keygen --out-dir keys
cargo run --locked -p edr-intel-builder -- build --fixture-dir fixtures/offline-v1 --key-file keys/fixture.seed --out-dir feed --sequence 42 --built-at 2020-01-01T00:00:00Z --expires-at 2099-01-01T00:00:00Z
```

時間與序號是**明確的測試輸入**；序號不取自時鐘。此工具不管理跨發布序號分配，端點仍由 updater 拒絕回滾。輸出含兩個壓縮 artifact、manifest、64-byte raw Ed25519 簽章，不含金鑰。新目錄在成功後才更名成目的目錄；既有 feed 不會被覆寫。重跑使用新的目的目錄；無需更改既有情報庫。

## 實作與驗收

- builder 的 main.rs、lib.rs、feeds.rs、測試與 offline_e2e example；新增 fixtures/offline-v1、更新依賴及鎖檔。使用既有 SQLite schema、manifest v1、單層 USTAR 和 updater 接受的 YARA-X 設定。
- fixture 是自製的 CC0 模擬資料，涵蓋 OSV 區間、NVD 正向 CPE 和 CVSS、CISA KEV 以 CVE 連結、MalwareBazaar 雜湊、ThreatFox domain，以及無害標記規則。來源名稱均帶 mock 標記。建庫器要求 fixture 的授權聲明；這不是對第三方資料的法律授權查核。
- 只支援文件所附的嚴格 mock 欄位子集。未知 JSON 欄位會拒絕輸入；已能解析但不支援的 NVD 條件不展平成命中。正式資料格式、授權、分頁、速率限制、API 整合均不在本輪。
- 驗收使用真正的 keygen/build、獨立驗證器、updater、掃描子程序。對照檔、受影響與已修復套件、CPE、CVSS 缺值、KEV 關聯及 domain 查詢都有斷言。金鑰在臨時目錄產生；保存的展示包只含實測 feed 和獨立的測試公鑰。
- 失敗案例包括壞規則、格式錯誤、無法對應的 KEV、無效序號、授權聲明缺失、不允許的 CLI 選項及覆寫既有目錄。失敗不發布半成品。
- 三平台 CI、真實線上來源、獨立安全審查及正式發布：**UNVERIFIED／未執行**。本輪未 commit 或 push。下一項是 Task 1.4b 通用感測器；尚未開始。

**Windows：PASS**。fmt、Clippy 與 workspace 全部 27 項測試通過；另跑 CLI 離線端對端成功。完整命令及退出碼見 TASK_1_4A_WINDOWS.log。匯出的第 42 版展示包在 TASK_1_4A_DEMO，兩個 artifact 的 SHA-256 已從磁碟重算並與 manifest 核對。
