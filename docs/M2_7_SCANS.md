# M2.7 · 手動掃描與排程掃描

**掃描不會移動檔案。** 命中表示某項已安裝的偵測特徵符合，不等於檔案已感染。每個命中檔案建立一筆 Pending 提案；掃描來源（ManualScan 或 ScheduledScan）及掃描當下的 SHA-256 隨提案寫入簽章帳本。從結果點「待審提案」可檢視及拒絕。只有原有監控根目錄的直接子檔案、且已設定隔離庫時，才提供核准隔離；其他位置不擴大執行權限。既有審批時效仍適用。

## 使用方式

先以受信任公鑰安裝已簽章情報，啟動同一 store 的 `svalinn daemon <watch> --quarantine <vault>`。Console 不啟動 daemon，也不自行讀檔掃描。
在「掃描」分頁按「立即掃描」即可開始預設的快速掃描，也可先選擇個別檔案、資料夾或本機磁碟。完整掃描不含記憶體、開機磁區或離線磁碟。快速掃描使用 daemon 執行帳戶的 Downloads、暫存目錄及平台啟動目錄，不代表所有使用者的個人目錄。「略過」表示有項目未檢查，不是全機安全結論。

排程使用 **UTC**，不隨夏令時間變更；不選「每週」即為每日。星期一為 1，星期日為 7。儲存時使用目前選取的掃描範圍。停用保留設定及上次執行摘要，重新啟用不改目標。桌面管理一組排程；IPC 最多八組。daemon 運行時，即使關閉 Console 仍會執行，不喚醒電腦。錯過時可略過，或恢復後補掃一次。舊預覽版建立的 OS 排程不會自動匯入或刪除；升級前請手動停用舊工作，以免舊安裝另行執行。

## 技術契約

- Rust 服務端獨占掃描槽（衝突回傳 SCAN_BUSY）。取消依 scan_id，通知背景 worker 中止；等到 Cancelled 才表示工作結束。背景使用單一隔離 worker，檔案間額外讓出 20 ms。跳過連結／Windows reparse point、不跨單次遍歷的檔案系統；排除情報、審計信任目錄及隔離庫。超限、權限及路徑錯誤計入略過並限頻記錄。不保證能防禦具有系統管理權限的同步替換。
- `scan-schedules-v1.json` 由 daemon 原子替換，非簽章帳本。先保存已認領時段才啟動；重啟發現未完成則標記 Failed，不重播。Skip 的準時容許區間為該分鐘；DelayedRun 合併多次錯過，服務忙時保留待補時段。每次排程掃描後持久化摘要；手動最近進度僅保存在記憶體。
- 保留原本 1 MiB frame、5 秒傳輸期限與私有 IPC 端點。JSON-RPC 新增 method / params：
  - `StartScan {scope,target_paths}` → SCAN_STARTED {scan_id}。Quick / CustomPaths / Full；僅 CustomPaths 接受 1–16 個絕對路徑。
  - `CancelScan {scan_id}` → SCAN_CANCEL_REQUESTED {scan_id}。
  - `GetScanProgress {}` → SCAN_PROGRESS {event}。event 可為 null，否則包含 scan_id、state、scanned_count、findings_count、skipped_count、current_path_hint（僅檔名）。畫面輪詢最近快照；不是主動推播或完整事件歷史。
  - `GetSchedules {}` → SCHEDULES {items}，含規格、next_due、last_run、last_summary。
  - `UpsertSchedule {schedule}` → SCHEDULE_SAVED {schedule_id}。規格為 schedule_id、enabled、scope、target_paths、weekday、hour、minute、missed_run (Skip / DelayedRun)。
  - `DeleteSchedule {schedule_id}` → SCHEDULE_DELETED {schedule_id}。
- `svalinn scan-control` 從 stdin 接收一個 method/params 物件，只做 IPC 轉接。原有獨立唯讀診斷指令 scan-path 不再是桌面掃描後端。
- 真實 Tk／本機 IPC／無害測試：`python tests/scan_console_e2e.py <console.pyz> <svalinn.exe>`。測試不掃真實磁碟或啟用 OS 排程。
