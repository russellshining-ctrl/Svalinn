# Svalinn Task 1.3a — IOC / YARA-X Scanner

**Windows：PASS。** 前置 Task 1.2 的本機三項強制命令均成功，本輪重新跑過其回歸測試。本輪沒有 commit、push、Release、網絡監控或阻斷行為。

| 退出門檻 | 本次證據 |
|---|---|
| 同一無害檔案雙重命中 | signed_smoke 產生臨時金鑰、簽署離線包、經真正的 updater 安裝後，由獨立掃描程序回報 IocHit 和 YaraMatch；普通對照檔 0 警報。 |
| 過期 IOC 不告警 | SHA-256 與 domain 各有過期測試；日期格式錯誤回報錯誤而非安全。domain 僅提供正規化後的精確 ASCII 查詢。 |
| 正確配對規則 | namespace + rule_name 複合鍵；關閉的規則不報；缺少 metadata 或編譯失敗回傳錯誤，不保留半份結果。 |
| 有界掃描 | 50,000,000 bytes；同一份有界讀取的位元組同時做 SHA-256 與 YARA。預設整體時限 10 秒；超限及父程序 deadline 均有測試。 |
| 強制驗證 | fmt、Clippy（warnings 為錯誤）、workspace 19 項測試、額外 signed_smoke 均 exit 0。完整命令、版本與退出碼在 TASK_1_3A_WINDOWS.log。 |

## 交付與信任邊界

edr-scanner 的 lib.rs 提供 scan_file；intel.rs 唯讀開啟已提交版本的資料庫；engine.rs 與 svalinn-scan-worker.rs 執行規則匹配。tests/scan.rs 測試錯誤與邊界；examples/signed_smoke.rs 是可重跑的跨元件測試。依賴與 Cargo.lock 已更新；updater 僅為 scanner 的開發測試依賴，不是執行依賴。

資料目錄與 worker 路徑必須由可信部署端提供。掃描器只使用單一已提交版本，沿用 updater 驗過的 .yar 來源，不載入遠端預編譯檔，也不自行重新驗證本地資料目錄；目錄 ACL 是必要前提。本輪每次重編規則以避免不可信快取；大型規則組效能未驗。輸入在讀取中若被外部改寫，不保證內容代表檔案系統的單一瞬間。

**UNVERIFIED：** 此工作樹未推送，沒有對應的 Linux/macOS CI 或 VM 驗收；Task 1.1 的舊 CI 不計入本次證據。後續 Task 1.3b 為 CVE/CVSS/KEV 比對，尚未開始。
