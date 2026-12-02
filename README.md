# Svalinn
Rust 端點偵測工具。Windows 本機開發版，**不是防毒服務，也不是執行前阻擋**。只使用有權測試的資料夾及無害樣本。附帶的離線情報只用於示範，不能判定真實端點安全。

想用視窗逐項核對並核准／拒絕提案，可使用 [16 語桌面審批介面與啟動說明](docs/M2_5_CONSOLE.md)。

## 開始（PowerShell）
從專案根目錄執行。先安裝本專案鎖定的 Rust 工具鏈及原生編譯工具，或使用隨附開發版二進位。三個程式 `svalinn`、`svalinn-validate`、`svalinn-scan-worker` 必須放在同一可信目錄。
```powershell
cargo build --locked --workspace
$bin = if ($env:CARGO_TARGET_DIR) { Join-Path $env:CARGO_TARGET_DIR debug } else { 'target/debug' }
$agent = Join-Path $bin svalinn.exe
# 建立全新、僅供本次測試的工作目錄；不要使用下載、共用或系統目錄。
$demo = Join-Path $env:LOCALAPPDATA ("Svalinn/demo-" + [guid]::NewGuid())
$inbox = Join-Path $demo inbox; $vault = Join-Path $demo vault; $store = Join-Path $demo store
New-Item -ItemType Directory -Path $inbox,$vault -Force | Out-Null
& $agent --store $store update --feed docs/TASK_1_4A_DEMO/feed --public-key docs/TASK_1_4A_DEMO/fixture.pub
& $agent --store $store --jsonl "$demo/events.jsonl" watch $inbox --quarantine $vault
```
等到出現 `ready`，在另一個 PowerShell 把下列純文字寫到上面顯示的監控目錄。省略 `--quarantine` 時只產生警報，不移動檔案。
```powershell
[IO.File]::WriteAllText((Join-Path $inbox 'demo.txt'), 'SVALINN-OFFLINE-DEMO-14A')
```
第二個視窗使用相同的 `$agent`、`$store`、`$inbox` 和 `$vault`。命中只會產生 `proposal_pending`，原檔仍在。核對清單中的檔名、雜湊與 ID，再決定是否隔離。
```powershell
& $agent --store $store proposals
$id = Read-Host '輸入已核對的提案 UUID'
& $agent --store $store approve $id    # 若不處置，改用 reject $id
# 僅在回覆 PROPOSAL_APPROVED 後：到第一個視窗按 Ctrl+C，再復原。
& $agent restore $inbox --vault $vault $id
Get-FileHash (Join-Path $inbox 'demo.txt') -Algorithm SHA256
```
`scan-file PATH` 做單次檔案偵測；`scan-vuln DIR` 讀取該目錄的 Cargo.lock / npm package-lock v2/v3。`--host` 額外讀取本機套件清單，不把清單送往情報服務。未知版本不是安全結論。退出碼：0 命令成功（包括有命中）、1 操作失敗、2 參數錯誤；watch 期間個別檔案錯誤與佇列遺失另記 JSONL。每次指定新的日誌路徑。

也可用 `daemon` 取代 `watch` 啟動前景 daemon。預設核准期限 300 秒；`daemon --proposal-ttl` 只接受 1–300 秒。兩個終端使用相同的情報庫，沒有外部 TCP 控制埠。核准後，案件 ID 就是提案 ID。系統檔與機碼沒有寫入執行器；ETW 降級不代表仍有機碼覆蓋。

本次實測、平台覆蓋與尚未驗證的項目，見 [M2 Task 2.4 驗收紀錄](docs/M2_TASK_2_4_ACCEPTANCE.md)。

## 隔離邊界
只觀察啟動後指定目錄的直屬檔案，不遞迴、不回掃歷史資料。125 ms 無新事件後掃描，不代表寫入者已關閉檔案。按 IOC 或 YARA 命中行動。隔離前後核對掃描的 SHA-256；保留案件記錄及同卷移動的原檔。復原會驗雜湊，若原位置已被佔用則保留隔離檔、不覆寫。要求檔案系統支援硬連結。拒絕已知硬連結、符號連結及 Windows reparse point。移動不能撤銷已開啟的控制代碼或停止已執行的程式。
- 只支援**可信、同一使用者獨用、不被其他程序改名或替換的目錄**。隔離庫與情報庫、監控目錄互不包含，隔離庫與監控目錄在同一磁碟區。請預先設定使用者專用 ACL；程式不替你稽核 Windows ACL。隔離庫不是不可執行的沙箱，不可開啟其中的 payload。
- 突然中斷可能留下只有 record.json 的未完成案件，或復原後原位置與隔離庫都有連結。先停監控、保留雙方檔案、比對記錄及 SHA-256；不可直接刪除原位置、不可用強制覆寫解決衝突。
- 事件佇列有上限；遺失或作業系統要求重掃時輸出 coverage_gap，不自動補掃。短命程序可能漏報，未捕捉完整命令列。

## 重現驗證
```powershell
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
python tests/postwrite_e2e.py $agent
python tests/m2_approval_e2e.py $agent
```
M1 狀態見 [驗收報告](docs/M1_ACCEPTANCE_REPORT.md)。程式碼採 MIT OR Apache-2.0，不授予第三方情報的再分發權。

## 線上情報擷取（本機測試，不改動端點）
新版 builder 支援 fetch-online --source kev，以及 --source osv / nvd 搭配 --id；每次需指定 --out-dir 至不存在的目錄。輸出 data.json 和 receipt.json，不是可安裝的簽章 feed。使用者私有暫存目錄的實測：
```powershell
python tests/online_intake_smoke.py (Join-Path $bin edr-intel-builder.exe) $env:TEMP
```

### 本機 abuse.ch 情報擷取（不會發布或變更端點資料庫）
在私人父目錄執行 `edr-intel-builder fetch-online --source threatfox --out-dir NEW_DIR`；將來源換為 `malwarebazaar` 可擷取近期雜湊。兩者均無需、亦不接受 `--id`。僅從目前程序的 `ABUSECH_AUTH_KEY` 取得憑證，請勿將金鑰貼到聊天、命令列或版本庫。輸出為未簽署的 data.json 與 receipt.json。未核准再散布，不可直接交給端點或上傳至公開儲存庫。
MalwareBazaar 查詢最近 100 筆 SHA-256；ThreatFox 查詢最近一天新增的 IOC，保留支援的 SHA-256、網域、IP 及 IP:port，絕不將指定埠擴大成整個 IP 命中。URL 等未支援項目只計數。以來源最後觀測時間（缺值時使用首次觀測）起算本地有效期 90／30 天；不以重抓時間延展。每次擷取是獨立快照，不是常駐的自動清理器；沒有連線遙測覆蓋的承諾。

### NVD 按日擷取變更
在私人暫存目錄執行 `edr-intel-builder fetch-nvd-window --day YYYY-MM-DD --out-dir NEW_DIR`。日期是已結束的 UTC 日，查詢的是 CVE 的最後修改時間，不是發布日。每頁最多 100 筆；逐頁核對日期、識別碼、起點和總數，再一次提交 data.jsonl 與 receipt.json。憑證選用本機 NVD_API_KEY，僅發往固定 NVD API；單次工作刻意放慢連續請求，不會協調多個獨立程序，請勿平行呼叫。出錯時保留既有快照，不將部分頁面當作成功。此子命令不下載樣本、不安裝情報，也不會更新排程或自動推進同步游標。

### OSV 單筆公告：本機簽章與端點驗證
使用臨時測試金鑰與私人目錄，執行 `edr-intel-builder build-osv-staging --id GHSA-35jh-r3h4-6jhm`，其餘參數同 `build`。或執行 `python tests/osv_signed_stage.py <編譯輸出目錄>` 重現完整流程。這是 fixture 加一則真實公告的本機測試包，不是增量訂閱或可再散布的正式資料庫。
目前僅對 npm / crates.io 單一有界 SEMVER 區間作判定；複合條件及其他版本模型記為不支援，撤回公告則拒絕建包。測試只建立鎖檔，不下載套件。

### 軟體盤點與熱更新同時進行時
一次非空的 `scan-vuln` 會固定使用同一個已安裝的情報版本。新版本啟用不會改變同一份報告後半段的判定；下一次盤點才會使用新版本。原版本若在盤點途中到期，程式會以非零狀態結束，不會自動改用另一版本補完報告。已輸出的 JSONL 是部分結果：收集端必須檢查退出碼，並用有效情報重新執行完整盤點。版本一致不代表對所有套件都有公告或足夠的判定資料。

## M1 平台支援

Windows x86_64、Linux x86_64 以 Tier 1（三平台矩陣中的原生 GitHub-hosted CI；本機或專用 VM 非必要）為目標；macOS arm64 以 Tier 2（原生雲端 CI）為目標。這是 Svalinn 自訂的分級，不是 Rust 官方背書，也不表示候選版已發布。哪些驗證已通過、哪些仍待補，見 [M1 平台證據表](M1_ACCEPTANCE.md)。

## M2.6 個人 SIEM 儀表板

Console 首頁可檢視本機近期警報、偵測依據及對應的待審提案。啟動方式與資料保留範圍見 [M2.6 儀表板](docs/M2_6_DASHBOARD.md)。

## M2 platform support

See [Windows, Linux and macOS: features, prerequisites, and native verification](docs/M2_9_PLATFORMS.md). Host network isolation is off by default on every platform.
