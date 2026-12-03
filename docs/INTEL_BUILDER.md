# 情報建置者指南：本機擷取與簽章測試

以下是建置者工具，不是端點安裝步驟。若只想試用掃描及審批，請從[專案首頁](../README.md)開始。

`edr-intel-builder` 支援 `fetch-online --source kev`，以及 `--source osv`／`--source nvd` 搭配 `--id`。每次以 `--out-dir` 指定尚不存在的目錄；產出的 `data.json` 與 `receipt.json` 是來源資料及擷取紀錄，不是端點可安裝的簽章情報包。從專案根目錄建置後，可在使用者私有暫存目錄執行：

```powershell
$bin = if ($env:CARGO_TARGET_DIR) { Join-Path $env:CARGO_TARGET_DIR debug } else { 'target/debug' }
python tests/online_intake_smoke.py (Join-Path $bin edr-intel-builder.exe) $env:TEMP
```

## 本機 abuse.ch 情報擷取（不會發布或變更端點資料庫）
在私人父目錄執行 `edr-intel-builder fetch-online --source threatfox --out-dir NEW_DIR`；將來源換為 `malwarebazaar` 可擷取近期雜湊。兩者均無需、亦不接受 `--id`。僅從目前程序的 `ABUSECH_AUTH_KEY` 取得憑證，請勿將金鑰貼到聊天、命令列或版本庫。輸出為未簽署的 data.json 與 receipt.json。未核准再散布，不可直接交給端點或上傳至公開儲存庫。
MalwareBazaar 查詢最近 100 筆 SHA-256；ThreatFox 查詢最近一天新增的 IOC，保留支援的 SHA-256、網域、IP 及 IP:port，絕不將指定埠擴大成整個 IP 命中。URL 等未支援項目只計數。以來源最後觀測時間（缺值時使用首次觀測）起算本地有效期 90／30 天；不以重抓時間延展。每次擷取是獨立快照，不是常駐的自動清理器；沒有連線遙測覆蓋的承諾。

## NVD 按日擷取變更
在私人暫存目錄執行 `edr-intel-builder fetch-nvd-window --day YYYY-MM-DD --out-dir NEW_DIR`。日期是已結束的 UTC 日，查詢的是 CVE 的最後修改時間，不是發布日。每頁最多 100 筆；逐頁核對日期、識別碼、起點和總數，再一次提交 data.jsonl 與 receipt.json。憑證選用本機 NVD_API_KEY，僅發往固定 NVD API；單次工作刻意放慢連續請求，不會協調多個獨立程序，請勿平行呼叫。出錯時保留既有快照，不將部分頁面當作成功。此子命令不下載樣本、不安裝情報，也不會更新排程或自動推進同步游標。

## OSV 單筆公告：本機簽章與端點驗證
使用臨時測試金鑰與私人目錄，執行 `edr-intel-builder build-osv-staging --id GHSA-35jh-r3h4-6jhm`，其餘參數同 `build`。或執行 `python tests/osv_signed_stage.py <編譯輸出目錄>` 重現完整流程。這是 fixture 加一則真實公告的本機測試包，不是增量訂閱或可再散布的正式資料庫。
目前僅對 npm / crates.io 單一有界 SEMVER 區間作判定；複合條件及其他版本模型記為不支援，撤回公告則拒絕建包。測試只建立鎖檔，不下載套件。

## 軟體盤點與熱更新同時進行時
一次非空的 `scan-vuln` 會固定使用同一個已安裝的情報版本。新版本啟用不會改變同一份報告後半段的判定；下一次盤點才會使用新版本。原版本若在盤點途中到期，程式會以非零狀態結束，不會自動改用另一版本補完報告。已輸出的 JSONL 是部分結果：收集端必須檢查退出碼，並用有效情報重新執行完整盤點。版本一致不代表對所有套件都有公告或足夠的判定資料。
