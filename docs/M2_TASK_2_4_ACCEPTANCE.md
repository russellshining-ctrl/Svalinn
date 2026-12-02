# Svalinn M2 — Task 2.4 驗收紀錄

2026-12-01，在 Windows x86_64 實測。分支 `codex/m2-dev`，起點 `f99c74a3e8c4f4ac5cd13e4ef79e559825d0c764`（本機 `origin/main`）。2.1–2.3 的既有未提交變更保留；本紀錄針對 2.4 的增量，不代表已合併或發佈。

## 審批與執行

使用隨 repo 附帶的測試公鑰、已簽章本機 feed 和 24-byte 無害 marker；監看、隔離庫、情報庫及事件檔位於各自的測試路徑。未使用惡意樣本、未寫登錄檔或系統檔，未要求提升權限。

| 實作／驗證 | 本機觀察 |
| --- | --- |
| 原版對照 | 同一工作樹修改前，`proposals` 結束碼 2；M1 的 `watch --quarantine` 不需人員核准即移走 marker。 |
| 零靜默隔離 | 啟用隔離後，寫入只建立 Pending；列出提案時來源位元組未變、隔離庫無該案。無 client 連線時也會逾期，帳本記錄 `PROPOSAL_EXPIRED`。 |
| 核准及防重放 | 修改來源後核准回 `TARGET_DRIFT`，新內容留在來源。手動拒絕後無法核准；合法核准只執行一次，重放回 `INVALID_PROPOSAL_STATE`。E2E 同時核對帳本事件順序、拒絕日誌及實際檔案狀態。 |
| 可逆性 | 停止 daemon 後依同一提案 ID 還原；還原內容的 SHA-256 為 `aef6b1029b16b710fc1cc5f98f1db5530299aa411c092852e717db3b02e2d3c2`。 |
| 執行白名單 | 只支援所設定監看根目錄之直屬一般檔案與專用隔離庫。登錄檔及系統檔沒有處置執行器；不會從單次遙測猜測舊值並回寫。 |

## 感測器與 IPC 的覆蓋邊界

- Windows：程序建立與 Run／RunOnce 值異動使用 user-mode ETW；單元測試以合成機碼路徑驗證比對。此帳號註冊 ETW 被拒（`0x80070005`）；本機觀察到 `ETW_REGISTRATION_FAILED` 及 `registry_coverage: false`，程序輪詢及檔案通知仍運作。**沒有**本機 ETW 正向事件實測；輪詢不能取代登錄檔事件。
- Linux：提供可選的 Aya 收集介面；預設使用 procfs／inotify，未載入 eBPF 程式。macOS 使用通用感測器。
- 本機 IPC 已接上列出、核准、拒絕三個命令。只有本機端點，未新增 TCP 服務。未實作的其他 RPC 不回假成功；未驗證未來完整桌面 console。
- 三平台 CI 已納入 IPC loopback 與審批 E2E。下列本機結果不能替代 GitHub Actions 三平台綠燈。

## 重現與驗證

在 repo 根目錄，依序執行：

```text
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --workspace
python tests/m2_approval_e2e.py <svalinn executable>
python tests/postwrite_e2e.py <svalinn executable>
python tests/monitor_restart.py <svalinn executable>
python tests/windows_watch_load.py <svalinn.exe>
```

Windows 最終結果：

- 三項強制命令依序均結束碼 0。標準測試輸出合計 82 個通過；1 個選用的公開 GitHub HTTPS 測試依既有設定略過。此外獨立工作池測試通過：兩個 PID 跨請求重用；刻意讓一個 worker 停滯後只有該 PID 被替換，另一個仍可回應；子程序未繼承 PATH。
- Debug workspace build 及四支 Python 測試皆結束碼 0。M2 審批 E2E 的拒絕由 client 以非零結束碼和英文 JSON 回報，是預期結果，不是腳本失敗。
- 寫入至觀察到警報的六筆樣本：修改前 265、266、281、281、297、281 ms；本版 156、172、172、157、172、172 ms。樣本僅代表本機無害 fixture，不是冷啟動或一般負載的延遲保證。
- Windows 批次測試：每批 24 個檔案、12 個 marker；不限額／192 MiB 限額兩組皆掃描 24 個、命中 12 個，零漏標、誤報及檔案錯誤，無回報丟棄／重掃。兩組 p95 分別為 641、656 ms。重啟測試確認既有事件檔未變、核准後的隔離案可還原並再次偵測。
- 除錯過程中曾觀察到本機測試程式建立程序耗時約 26 秒。正式掃描仍保留單檔 10 秒截止時間；啟動本身納入截止時間，每個槽位只准一個未完成的啟動。Windows 合成測試使用較長預算，沒有關閉任何系統防護。
- 原始執行紀錄可對照交付證據目錄的 `release-commands.txt`、`release-native.txt`、`release-*.log`；較早的失敗紀錄另外保留。還原腳本預設只檢查補丁，不套用；實際工作樹未執行還原。

補充編譯檢查：在 Windows 對 `x86_64-unknown-linux-gnu`、`aarch64-apple-darwin` 分別執行 `cargo check --locked --target <target> -p edr-sensor-generic -p edr-approval -p edr-ipc`，兩者結束碼皆為 0。這是三個 crate 的交叉型別檢查，不是全 workspace 的連結、執行或原生 CI。
