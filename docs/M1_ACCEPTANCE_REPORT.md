# Svalinn M1 驗收｜2026-11-30

## 候選版結論：M1-Offline MVP 已驗證；完整 M1 未通過

產品提交：`9320b5d6bfea1355c59f5b72b451330ca8384011`。下表是這一版本的結論；其後各節是歷次工程紀錄，不應把舊版數字當成新版結果。

| 門檻 | 結果與證據 |
|---|---|
| 原生品質與解包後 CLI | **PASS**。[三平台 PR 工作](https://github.com/russellshining-ctrl/Svalinn/actions/runs/46422592642)：fmt、Clippy（拒絕警告）、workspace tests、build、解包後寫入偵測與可逆隔離、程序輪詢、監控重啟及平台盤點。另有[原生 release 模式打包演練](https://github.com/russellshining-ctrl/Svalinn/actions/runs/46422592667)；沒有發布資產。 |
| Linux 專用客體 | **PASS，限已測情境**。[離線 Ubuntu VMware 收據](https://github.com/russellshining-ctrl/Svalinn/pull/1#issuecomment-7279796724)。基線六次寫入 173.573–194.324 ms；1 CPU 配額、384 MiB、零 swap 時六次為 182.843–191.527 ms。兩種模式結束時 pending 與 drops_or_rescans 皆為零。隔離還原內容一致；客體拒絕遭竄改更新，重開機後 7 個儲存區檔案雜湊不變且 IOC/YARA 雙命中。不是斷電驗證。 |
| Windows 專用客體 | **UNVERIFIED**。Windows 原生 CI 與開發機解包 E2E 通過，但不替代專用客體。新版 ISO SHA-256：`0d68da14a875de6679d3666bcefdf11c406d85c78bf4700076f25da708863881`。待客體 START → 重新開機 → RESUME 與完整日誌。 |
| macOS arm64 CLI | **3/4**。[原生工作紀錄](https://github.com/russellshining-ctrl/Svalinn/pull/1#issuecomment-7279109471)：Darwin arm64；品質、解包 E2E、臨時 .app 與拒讀、21 筆唯讀系統盤點比對通過。尚無獲批准 staging 的 github-release: 正向驗章安裝。沒有桌面互動或實機覆蓋聲明。 |
| 線上情報與發布（1.5） | **BLOCKED**。public-three 不等於五來源授權實測。[逐來源權利審查資料](https://github.com/russellshining-ctrl/Svalinn/pull/1#issuecomment-7278990254)不是授權決定。[唯讀發布前檢查](https://github.com/russellshining-ctrl/Svalinn/pull/1#issuecomment-7279257324)：main 未受保護、當時沒有 staging workflow 或 repository 級端點公鑰；沒有 release。不可用本機簽章或打包演練代替。 |
| 獨立安全審查與結案（1.6） | **BLOCKED**。PR #1 未有獨立 review；無人類結案或發布批准。工程測試不可充當審查。 |

## 歷史基線：早期 Windows 寫入後偵測

**狀態：Windows 本機離線候選；完整 M1 尚未通過。** 本次範圍新增「寫入後可逆隔離」，只在明確指定隔離庫時開啟，原有預設偵測模式不移動檔案。未安裝服務，未變更防毒設定，未使用真實惡意樣本。

| Gate | 結果與證據 |
|---|---|
| Windows build / fmt / clippy / test | PASS。本次使用工作區鎖檔；29 個 Rust 測試通過。見 POSTWRITE_BUILD.log、POSTWRITE_CLIPPY.log、POSTWRITE_TEST.log。|
| 離線更新、偵測、盤點 | Windows PASS（限定已測輸入）。簽章 fixture sequence 42 → update → Cargo.lock 受影響評估 → scan-file IOC + YARA。離線建包證據見 TASK_1_4A.md。新版 CLI 可直接重現。|
| 寫入後偵測 | PASS（小樣本）。同一 Windows 開發主機，debug binary，24-byte 無害 marker；兩次獨立啟動，每次 3 次依序寫入。從寫入前到測試程式讀到完整 JSONL 警報：328、312、313、313、312、329 ms；p50 313 ms，最大及 nearest-rank p95 329 ms。正常文字 2/2 無警報，6/6 marker 命中，兩次結束時 pending=0、drops_or_rescans=0。不是效能保證。見 POSTWRITE_E2E.log 及 tests/postwrite_e2e.py。|
| 可逆隔離 | PASS（可信私有目錄）。偵測模式 3/3 保留原件，隔離模式 3/3 移走原件。還原時同名檔案存在，實際退出 1 且其內容未變；移除測試佔位檔案後恢復成功，SHA-256 相同。單元測試另外驗證檔案變更、硬連結、隔離內容損壞、非法檔名、重複還原。|
| 程序與軟體盤點 | 部分。已實作程序輪詢及 Cargo/npm/平台收集器；無各平台系統盤點、權限不足、程序事件和壓力情境的完整驗收。|
| 線上情報及 staging（1.5） | 未完成。離線 fixture 不代表已整合真實 API。未確認完整來源授權、staging 簽署設定與發行端驗章；沒有發行或變更 secrets。|
| 三平台／獨立審查／VM（1.6） | UNVERIFIED。三平台工作流程已加入 post-write E2E，但未推送本版。先前 1.1 CI 不代表本版。此主機 Get-VM 回覆權限不足；未進行專用 VM、資源受限、崩潰與斷電持久性驗收，亦無獨立審查結論。|

## 重現與恢復
見專案 README。以日誌內 id 執行 restore；不要以覆寫取代衝突處理。若作業中斷，先保留 record.json 與 payload.blob，不要執行隔離內容。此版本信任本機操作者、程式、同卷私有目錄及其 ACL；不能阻止其他有權限的程序執行、改名、修改目錄或使用已開啟的檔案。若需在不可信或多人共用目錄運作，須先完成控制代碼級競態防護、跨平台檔案權限、負載和崩潰測試。

## 1.5 進度：真實來源擷取（2026-11-30）
Windows builder 的 fetch-online 已在私人暫存目錄實測取入 CISA KEV 全目錄（本次 1,808 筆）、OSV 與 NVD 各一個明確 ID。測試獨立重算整理後資料的 SHA-256、驗證 ID 與筆數。原始命令、URL、時間、退出碼和兩份摘要見 ONLINE_INTAKE_TEMP.log。首次只使用內建根憑證時三來源均以 UnknownIssuer 拒絕；啟用作業系統信任庫，未停用 TLS 驗證。寫入 Documents 下的 staging 曾收到存取被拒，未輸出成功快照；改用使用者暫存目錄成功。拒絕原因未進一步確定。
此功能是本機未簽署資料擷取，不是端點 feed；不會替換既有情報、發布資料、傳送主機盤點或讀取正式金鑰。OSV/NVD 只測指定 ID，尚無全量同步、分頁或增量新鮮度驗收。abuse.ch 來源、簽章發布及專用 VM 等門檻仍未完成。新建唯讀 GitHub 手動 smoke workflow，尚未推送或執行。

## 1.5 本機線上 KEV 簽署、安裝與竄改負例
build-kev-staging 直接從固定 CISA 來源重新下載並驗證目錄，不從本機 unsigned receipt 推導信任。使用本次建立、用後刪除的測試金鑰。簽章資料庫保存來源、目錄版本、上游 SHA-256、擷取時間及 staging 標籤。為保留原有偵測回歸測試，測試包明確混合 fixture 基線及真實 KEV；不可作正式情報發布。KEV 成員身分不代表本機安裝的軟體受影響。
Windows PASS：先安裝序號 50；兩份序號 51 測試副本分別更改簽章和資料庫成品各一個位元，更新器回報 SIGNATURE / INTEGRITY，state.json 與序號 50 保持不變。完整 51 成功安裝；以唯讀 SQLite 查核來源 CISA:KEV 共 1,808 列、目錄 2026.11.27，原有無害樣本仍雙命中。證據：KEV_STAGE_E2E.log；可用 tests/kev_signed_stage.py 搭配編譯輸出目錄重現。這是本機檔案來源安裝，不是遠端 GitHub staging release 驗收。

## 1.5 abuse.ch metadata adapters（2026-11-30）
已加入固定 POST 端點與本機未簽署摘要，不擷取或執行樣本。兩個來源的 live authenticated intake 均未驗證：本環境未配置 ABUSECH_AUTH_KEY。無授權再散布結論；未納入任何發布。ThreatFox 未識別查詢狀態視為失敗而非零筆成功。fixture 驗證大小寫正規化、保留 IP:port、重複與不支援計數、日期邊界及拒收無效資料。MB/TF 本地有效期分別為 90/30 天。
Windows fmt、Clippy、35 個 Rust 測試及 build 均退出 0（ABUSECH_BUILD.log）。兩來源缺憑證與不允許 ID 共四個 CLI 負例均退出 1，沒有留下輸出或 staging（ABUSECH_NEGATIVE.log）。重新測試同一版本的 post-write：6/6 命中，寫入至讀到警報 281–313 ms；3/3 隔離，同名還原遭拒，再還原位元內容與原始相同（ABUSECH_POSTWRITE.log）。僅開發主機上的無害測試。候選版三平台 CI、獨立審查、專用 VM、staging release 尚未通過；M1 未結案。

## 程序感測與命令列隱私（Windows 開發機）
修改前，新子程序能被觀測，但父程序 PID 驗證失敗（PROCESS_BASELINE.log，exit 1）。修改後以 (PID, 啟動時間) 作為快照識別，不再將可變的名稱當作識別；新增 ppid，平台無法提供時為 null。仍只記錄觀測到的程序，不宣稱完整的啟動遙測，也不擷取命令列或執行檔路徑。若 PID 在相同啟動時間解析度內重用，仍可能辨識不出。
實測基線程序未被誤報，新長命子程序 1/1（2,031 ms，父 PID 正確且只回報一次），五個短命程序 0/5；這是兩秒輪詢的可重現盲點。JSONL、stdout 及 stderr 均未出現測試 argv 標記。本版六次無害檔案寫入均告警（281–328 ms），隔離、拒絕覆寫及還原內容檢查均通過。命令與證據見 PROCESS_BUILD.log、PROCESS_E2E.log、tests/process_e2e.py；三平台 workflow 納入相同測試，但目前只實測 Windows，不代表已通過 CI 或 VM 驗收。

## 強制中止監控後再啟動（Windows 開發機）
tests/monitor_restart.py 安裝已簽署的本機 fixture（序號 42），監控寫入無害 marker，等待 JSONL 確認隔離，再強制終止本測試啟動的 watcher（退出 1，沒有 stopped 事件）。重用原日誌路徑時 watcher 退出 1，原日誌逐位元不變；使用新 JSONL 路徑及同一 store 以僅偵測模式啟動，依原案件 ID 還原成功，再次產生 IOC 和 YARA 告警。還原內容 SHA-256、案件記錄及 state.json 均符合預期，隔離 payload 已清除。原始命令和輸出：MONITOR_RESTART_E2E.log。執行方式：python tests/monitor_restart.py <svalinn執行檔>。
這是隔離確認後的程序中止，不是移動檔案或還原操作中途的故障注入，也不是斷電、核心崩潰或專用 VM 驗證。三平台 CI 已加入同一測試，尚未驗證遠端結果。恢復操作應保留舊日誌、指定新的 JSONL 路徑，並使用原 watch 目錄、vault 及案件 ID；不要在自動隔離模式下還原仍會命中規則的檔案。

## 可攜式 Windows M1 驗證包（非發布品）
本機建立 target/validation-kits/Svalinn-M1-Windows-AMD64-local.zip，27,098,474 bytes；SHA-256 F33ADED007CF4826741FF58ED40AA79F7CA5BED4748E486BD9BB0DA0C1F95AAC。僅含端點與兩個必要 worker、授權文件、無害測試及測試 feed／公鑰，不含私鑰。這是未簽署的 debug 候選工具包，不是正式安裝程式；不得用內附公鑰作正式信任根。
獨立暫存目錄驗證：比對白名單及 14 個項目摘要，使用解包後的程式、測試與 fixture，而非工作區內的程式，三組 E2E 全部退出 0。寫入至觀測警報 281–313 ms（6/6），隔離／拒絕覆寫／還原成功；程序與中斷後重啟亦通過。日誌 CANDIDATE_KIT_E2E.log、CANDIDATE_KIT_BUILD.log。三平台 CI 設定改為解包後測試；尚未取得遠端結果、乾淨 VM 驗收或執行 tag／Release。重建：python tools/package_candidate.py --bin-dir <包含三支工具的目錄> --output <新的zip路徑>；離線驗證：python tests/candidate_kit.py <本機可信的zip路徑>。

## NVD 修改日分頁擷取（Windows 開發機）
先前 builder 對 fetch-nvd-window 回覆 unsupported command（exit 1）。加入固定 NVD 端點、已結束 UTC 日的 lastModStartDate/lastModEndDate、分頁間至少 6.2 秒、選用敏感 apiKey header、單次工作上限及全有全無的本機輸出。fixture 驗證完整／空頁、起點或總數漂移、重複 CVE、短頁及資料超出日期時的處理。測試確認失敗不留下目的目錄或 staging。
實際查詢 2026-11-27 UTC：取得 649 筆不同 CVE，頁長 100、100、100、100、100、100、49；CLI 退出 0，獨立驗證所有資料日期、跨頁偏移與 SHA-256 5c1b384a88ddb8d4ea6c6d2e2d42f1cc3570d168be3b06843706d4389e9345e4。證據 NVD_WINDOW_LIVE.log，程式 tests/nvd_window_smoke.py。NVD 不是不可變快照；日後重查同一天不保證相同結果。這是指定日期的增量擷取，不是自動補齊歷史或把 NVD 資料裝入已簽署的端點 feed。NVD_WINDOW_BUILD.log 記錄本版格式、Clippy、測試、建置均退出 0。未推送、未執行遠端 workflow。

## Windows Registry 盤點完整性（本機唯讀實測）
以另一份 Python winreg 程式唯讀列舉 HKLM／HKCU 的 32／64 位元 Uninstall 檢視，按 hive、檢視、子鍵、名稱及版本逐筆比對 CLI。原版回報 317 筆，不符 373 筆具 DisplayName 的參考觀測（WINDOWS_INVENTORY_BASELINE.log，exit 1）。修正版回報 373/373，其中 57 筆沒有可用版本；這些觀測仍保留，並明確標示版本未知。筆數不是去重後的產品數，共用登錄檢視可重複觀測同一項。未使用 --host 時空目錄回報 0 筆；不猜測 CPE，不讀取卸載命令、不修改 Registry。詳細本機軟體清單不寫入測試日誌。
Windows 的缺值與拒絕存取分開處理；權限錯誤會令本次盤點失敗，不會被視為掃描成功。權限錯誤路徑為單元測試注入，不代表已在受限 Windows 帳戶完成測試。格式、Clippy、工作區測試與 build 通過；修正前 lint 錯誤亦已保留。證據 WINDOWS_INVENTORY_BUILD.log、WINDOWS_INVENTORY_E2E.log。
新的本機測試包 target/validation-kits/Svalinn-M1-Windows-AMD64-inventory.zip（SHA-256 C66DB5B6FE86CCA9EB6E386E04AA559166AFEEE6DE562ABB69DBB8D7196918B5）包含本次變更；從獨立暫存目錄核對 15 項摘要，重跑寫入後偵測與隔離、程序監控、中斷還原及 Windows 盤點，均退出 0（WINDOWS_INVENTORY_KIT.log）。舊版包保留未覆寫；本次沒有推送、標籤或發布。

## 短時突發寫入與資源觀測（Windows 開發機，非 VM）
使用上一節 SHA-256 已核對的 Windows 驗證包，解包後以僅偵測模式量測。每輪 8 秒，每個有負載的回合連寫 12 個無害 marker 與 12 個普通文字檔。Windows Job Object 包含 watcher 和掃描子程序；量測累計 CPU 時間、尖峰 committed memory、程序 I/O 傳輸量，以及最後的 JSONL 檔案長度。I/O 傳輸量不等於實體磁碟讀寫量，committed memory 不等於 RSS。主機不是隔離效能實驗室，測試期間亦曾執行工作區驗證。
| 情境 | 已掃描／寫入 | marker 命中／正常檔誤報 | 告警 p95 | 工作群 CPU 時間 | 尖峰 committed bytes | JSONL bytes |
|---|---:|---:|---:|---:|---:|---:|
| 未寫入基線 | 0/0 | — | — | 109 ms | 3,399,680 | 392 |
| 24 檔突發 | 24/24 | 12/12、0/12 | 3,453 ms | 1,266 ms | 7,073,792 | 15,839 |
| 24 檔突發，工作群記憶體上限 192 MiB | 24/24 | 12/12、0/12 | 3,625 ms | 1,406 ms | 7,012,352 | 15,955 |

兩輪有負載測試各有 25 個程序納入計數；監控停止時 pending、file_errors、drops_or_rescans 均為 0，檔案內容未變，落盤 JSONL 與 stdout 事件逐筆相同。p95 自寫入前至測試端讀到首個告警計算。192 MiB 上限生效但未接近耗盡，不能證明低記憶體故障恢復。結果顯示單檔延遲不可外推至突發負載；這不是長時間吞吐量、即時阻擋或三平台效能保證。完整輸入與計數見 tests/windows_watch_load.py、WINDOWS_WATCH_LOAD.log；Windows 工程驗證見 WATCH_LOAD_BUILD.log。

### 2026-11-30｜OSV 單筆公告簽章 → Windows 端點
原版不支援 build-osv-staging（exit 1）。本次從固定 OSV API 擷取 GHSA-35jh-r3h4-6jhm，以臨時金鑰簽署序號 52，由端點既有更新器安裝。簽章資料庫保存原始回應 SHA-256、URL、擷取／修改時間、別名與 staging 標識。兩份 lodash 鎖檔分別為 4.17.20（Affected）與 4.17.21（OutsideAffectedSet）；lodash.template 的 4.5.0（Affected）與 4.5.1（OutsideAffectedSet）另驗證包含末版的界線。均未下載或執行套件。此結果不涵蓋全庫、其他公告或正式發行。
Windows fmt、Clippy、42 個 Rust 測試及 build 通過；另用既有簽章 fixture 回歸 post-write：6 次觀察到警報（281–313 ms）、3 次隔離、拒絕覆寫同名檔、還原後 SHA-256 與原始一致。證據：OSV_STAGE_BUILD.log、OSV_STAGE_E2E.log、OSV_STAGE_POSTWRITE.log。未推送、未發布；正式 M1 狀態不變。

### 2026-11-30｜GitHub staging 發布流程：本機演練，不是遠端驗收
新增六小時唯讀驗證與需另行批准的合成資料預發布流程。以一次性金鑰實測序號 73、五項資產、端點驗章與無害 marker 雙命中；不同公鑰被拒，對同一輸出再次建包被拒且原有雜湊未變。actionlint 退出 0。未建立遠端環境、secrets、tag 或 release。啟用條件與未驗收範圍見 STAGING_RELEASE.md。

### 2026-11-30｜直接讀取私有 staging release：工程已加入，正向遠端驗收待執行
原版對 github-release: 來源當成本機路徑並退出 1。新版解析固定倉庫的精確 prerelease tag，以 API asset ID 下載，限定單跳 CDN、不轉發 token，要求簽章序號對應 tag。不更動普通 HTTPS 的拒絕跳轉政策。workflow 已加入獨立 contents:read 的端點安裝與掃描步驟；尚無該 workflow 的遠端執行紀錄。
Windows fmt / Clippy / 45 個預設 Rust 測試 / build 成功；另行啟動的公開 GitHub 校驗清單傳輸測試與已知 SHA-256 相符。匿名查詢不可見的 Svalinn 測試 tag 得 404；無效 tag 在連線前被拒，兩者均未改動已安裝的序號 42 或其檔案，無害 marker 仍雙命中。不能由此推論私人 token 有效、該私有 tag 存在或真實發布成功。
新版 Windows 測試包重新解壓後，寫入後偵測、隔離／還原、程序事件、強制終止後重啟及本機軟體盤點測試成功。kit SHA-256: 8D3415CD3F6E72D05F7D88FCE2623E2FA9B1075057944607186CA40D61E46CB7。證據：GITHUB_FEED_FINAL.log、GITHUB_FEED_NEGATIVE.log、GITHUB_FEED_KIT.log。三平台候選 CI、獨立審查、專用 VM、私有 staging release 均未宣告通過。

### 2026-11-30｜熱更新期間的整份盤點一致性
以臨時金鑰簽署兩個無害情報包；同一版測試套件在序號 60 與 61 的判定故意相反。原版盤點 1,800 筆，中途啟用 61 後，8 筆用 60、1,792 筆用 61，CLI 卻退出 0。修正後整份報告的 1,800 筆均為序號 60 的 Affected；下一次盤點才回報序號 61 的 OutsideAffectedSet。另實測使 60 在途中到期：盤點停止並非零退出，不將先前部分結果當作完整報告；新盤點仍可使用有效的 61。
Windows fmt、Clippy、45 個預設 Rust 測試、build 與 CI 工作流程靜態 lint 通過。解壓新版候選包後，無害寫入警報 6/6（281–391 ms），隔離、拒絕同名覆寫、還原雜湊、程序及重啟測試通過。新版套件 SHA-256：486AF23408DE4C275E39F17349AE102C5A23F1BC34FC7A61842B022C14E42AE0。證據：INVENTORY_HOT_UPDATE_BEFORE.log、INVENTORY_SNAPSHOT_FINAL.log、INVENTORY_PIN_BUILD.log、INVENTORY_PIN_KIT.log。這是開發主機測試，非專用 VM、獨立審查或遠端三平台驗收。

### 2026-11-30｜Debian 主機盤點與候選包回歸
原收集邏輯抽出並以相同輸入測試（cargo test --locked -p edr-sensor-generic debian::，exit 1）：hold ok installed 實得 0 筆、預期 1 筆；雙架構測例實得 0 筆、預期 2 筆；毀損記錄未報錯。修正後按當下 installed 狀態而非預定動作盤點，保留版本及各記錄，不推斷 CPE 或漏洞。半安裝、只餘設定檔等狀態不在此盤點範圍。繼續使用 16 MiB 輸入上限，超限報錯。
Windows 已通過 fmt、Clippy、48 個 Rust 測試及 build。Linux 候選包新增 opt-in 盤點對照 dpkg-query 的唯讀測試；本機僅驗證解析邏輯及 Python 語法，尚無 Linux 原生測試結果。
本次 Windows 候選包使用無害 marker：6/6 警報，281–313 ms；隔離、拒絕覆寫、還原 SHA-256、程序、重啟及 Windows 盤點均通過。驗證命令及原始輸出見 DPKG_VALIDATION.log、DPKG_KIT.log。未推送、未發行；此非 VM 或獨立審查結果。

### PR #1：首輪原生 CI 與 macOS 修正
首版 d73b2ce 的 macOS push 工作確認無害寫入後警報 6/6（200–263 ms）且還原 SHA-256 相同；隨後程序監控測試在 ready 前失敗，故整項沒有通過。測試現在先解析臨時目錄實際位置，不放寬端點的符號連結禁令；非零退出會回報原因。本機另重現原 macOS 資料轉換在版本缺失時漏列 bundle。修正後以 unknown 表示未知版本，不猜測為安全；候選包加上 macOS 專屬 plistlib 交叉比對，只輸出數量。Windows fmt、Clippy、50 個 Rust 測試、build 及修正後的程序測試通過。原生結果以對應提交的遠端 CI 為準。

### PR #1：macOS 原生回歸與 Linux 打包診斷
提交 0c2ff4d 的 macOS push job 141783438560 成功：寫入警報 6/6（239–383 ms），隔離後還原雜湊一致、程序事件與重新啟動均通過。獨立 plistlib 對照的 21 筆觀察完全相符；這是 GitHub hosted runner，不是專用 VM。首版 Ubuntu job 141781017770 在解壓前因未壓縮總量超過 512 MiB 而拒絕，並非隔離行為測試通過。CI 改為不產生開發／測試的除錯符號，仍使用 debug assertions、同一驗收腳本及原有大小限制。
延遲退出門檻：舊腳本在測試觀察端刻意延遲 1.15 秒後，實測首筆 1,156 ms 卻退出 0；新版用單調奈秒計時，任何一筆超過一秒就非零退出。相同故障演練退出 1，未延遲的 Windows 原生測試六筆為 297、312、266、281、313、297 ms，退出 0。此演練驗證測試器，不代表感測器本身有 1.15 秒回歸。Linux／Windows 遠端及新提交完整矩陣另計，不以舊提交結果代替。

### PR #1：修復 Windows runner 的乾淨簽出差異
提交 6fb1e9a 的 PR run 46400527587 已結束。Ubuntu、macOS 均通過整套驗收，包括各 6 筆寫入（Ubuntu 182.511–183.608 ms，macOS 220.345–251.234 ms）及還原雜湊；另對照 dpkg-query 1,233 筆及 plistlib 21 筆。Windows 通過建置及併發更新／到期測試，但候選包中的已簽 fixture 因 SQLite schema objects differ 被拒，不能算通過。
本機用 Git core.autocrlf=true 重新簽出，實測同一 SQL 新增 38 個 CR，SQLite 儲存的 4 個 schema object 定義不同。指定 SQL 一律 LF、5 個已簽／信任 fixture 檔案不作文字轉換後，兩種 checkout 設定均逐位元相同，SQLite 差異歸零；未更改驗章、DB 結構比對或資料包。新增跨平台回歸測試 tests/schema_checkout.py，遠端結果須對照修正後 SHA。

### PR #1: verified offline matrix (ab6df62), 2026-11-30
GitHub PR run 46403272768 succeeded on all three hosted runners. Six writes per OS: Windows 187-203 ms, Ubuntu 172.442-183.186 ms, macOS 206.173-312.620 ms. All three restored the same fixture SHA-256. CI is not dedicated-VM evidence. The Windows VM handoff for ab6df62 remains pinned to that earlier candidate.

### Task 1.5: single-CVE NVD signed local staging
The old builder returned exit 1 for build-nvd-staging (unsupported command). The new opt-in command fetches one advisory by exact ID from the fixed API, using the existing transport and limits; records the raw response digest, status, modified/fetch times, attribution of supported primary CVSS metrics, and local-only redistribution status in the signed database. It maps only a complete disjunction of literal application CPEs. An unsupported term invalidates the mapping for the whole advisory; it cannot turn into an all-clear or a partially flattened match. Only Analyzed/Modified records are accepted. This is not a full catalog, CPE inference from host inventory, provider license clearance, or a published feed.

Windows developer host: fmt/check, Clippy with warnings denied, workspace tests (52 passed; one opt-in test ignored), and locked build succeeded. Live local end-to-end: privately generated disposable key, signed sequence 71 (CVE-2019-20205; exact libsixel 1.8.4; 3.1 score 8.8, no 4.0 score), then sequence 72 (CVE-1999-0003; unsupported full condition, no 3.1/4.0 score). Corrupt signature rejected with exit 1; prior state bytes unchanged and no 72 directory created. Correct signature installed; benign IOC and YARA matches on both versions. Separate post-write regression: six writes 281-313 ms, restore hash matched. No advisory software was installed. Commands: cargo fmt --all -- --check; cargo clippy --locked --workspace --all-targets -- -D warnings; cargo test --locked --workspace; cargo build --locked --workspace; python tests/nvd_signed_stage.py BIN_DIR; python tests/postwrite_e2e.py BIN_DIR/svalinn.exe. Local evidence: NVD_SIGNED_{CLIPPY,TEST,BUILD,E2E,POSTWRITE}.log. New candidate requires its own CI. Independent review, dedicated VM, authorized remote staging and human release approval remain unverified.

### Task 1.5: native endpoint packaging gate and Windows release-profile rehearsal
Before this change there was no workflow for v* binary packaging. Added tag-binaries.yml: requires a newly created protected version tag, matching protected main tip and independent approval for the binary packaging environment. All jobs are read-only for repository contents. Approved native archives are retained as Actions artifacts only. A PR touching packaging rehearses the same release build and extracted executables on three platforms, without upload or approval. See TAG_BINARY_PACKAGING.md.
Windows local: cargo build --release --locked -p edr-agent -p edr-scanner -p edr-updater --bins passed. Using test label v0.0.0 (no tag), packaged release-mode endpoint binaries from 2d8078e, re-opened ZIP, verified the six exact members and SHA-256 hashes. Six writes: 250, 218, 235, 219, 234, 219 ms. Same-name restore rejected; successful restore SHA-256 matched. Identical output directory rejected. Archive digest b3266f18a5ad73d3339e51e6b4e926c63691aff63addbd35675d54a3bc985d09. Local logs: TAG_NATIVE_BUILD.log, TAG_NATIVE_E2E.log, TAG_NATIVE_OVERWRITE.log. The authorization predicate accepted the synthetic valid case and rejected twelve negative cases. actionlint passed. This is not real release approval, signing, or dedicated-VM acceptance.
Read-only GitHub preflight on 2026-11-30: main reported protected=false. Neither svalinn-staging nor svalinn-binary-packaging environment was visible (HTTP 404 with available access; not proof of absence). No protection, permissions, environments, secrets, tags or releases were modified. Authorized remote staging and protected tag acceptance remain blocked pending operator setup and independent approval.

PR run 46406127419 for 2d8078ed603f7c1443b81dfb494a2f389ba1e11a completed successfully: six controlled writes each, Windows 172-250 ms, Ubuntu 172.482-183.445 ms, macOS 187.775-294.944 ms; all restored fixture hashes matched. This records hosted CI for the NVD candidate, not acceptance of the new tag workflow.

### Combined private staging: public-three verified, five-source live pending
Use `edr-intel-builder build --online --osv-id ADVISORY --nvd-id CVE` with the usual fixture, seed, timestamps, sequence and output arguments. Default is all five sources; explicitly set `--sources public` for OSV/NVD/KEV alone. One transaction and one signed bundle; both modes include synthetic detection fixtures. The full build queries only abuse.ch metadata, requires ABUSECH_AUTH_KEY and does not silently downgrade. Port-specific observations are counted, never broadened; overlaps retain the first indexed rule and record alternate provider evidence without extending its TTL.

Windows opt-in rehearsal: `python tests/combined_signed_stage.py BIN_DIR` verified missing-key cleanup and installation of signed sequence 81. OSV, NVD and CISA agreed on KEV due date 2021-12-24 for CVE-2021-44228. No abuse.ch credential was available; provider overlap/port handling tested with synthetic metadata only. No feeds published. Offline workspace: 53 passed, 1 opt-in ignored; post-write regression: six alerts, 281–312 ms, byte-identical restoration. Not VM acceptance or a release.


### Task 1.6: dedicated guest evidence for product commit 9bbb93b

Tested revision: `9bbb93b7fd0e15f30abf796fefec69e5200d6793`. This evidence update is documentation-only. **M1 is not signed off.**

| Environment | Observed result | Limit |
| --- | --- | --- |
| Ubuntu 24.04.5 x86_64, dedicated VMware guest, disconnected NIC | Non-root run: six benign fixture writes alerted in 188.191-201.781 ms; audit and isolate both stopped with zero pending and zero drops/rescans. Restore refused to overwrite an occupied destination; successful restore reproduced the fixture SHA-256. | Measures six controlled writes, not every write or pre-execution prevention. |
| Same guest, recovery | Monitor crash/restart preserved the acknowledged log. Across a real guest OS reboot (distinct boot IDs), seven store files remained byte-identical. Tampered update rejected; prior state still reported both IOC and YARA hits. Package observations matched 664 dpkg-query entries. | Process polling saw the long-lived child but missed all five short-lived children. |
| Windows dedicated VMware guest | Offline guest test medium prepared. No verified guest test transcript. | Boot and host rehearsal are not guest acceptance. |
| macOS dedicated guest | No dedicated guest result. | Hosted macOS CI is not a substitute. |
| GitHub Actions on the tested revision | Contract run 46411348823 passed Windows/Linux/macOS. Native package rehearsal run 46411348785 passed all three. | Approval and actual packaging jobs skipped. No publication or independent sign-off. |

Baseline and reboot evidence: PR #1 comment 7277901504. Full five-provider live intake remains unverified without the abuse.ch credential. Independent review, approved staging and release remain open.

**Bounded-resource run.** The same three endpoint binaries and test script matched the archived inputs by SHA-256. The non-root systemd service ran `tests/postwrite_e2e.py` at a one-CPU quota, 384 MiB memory limit and zero swap allowance. All six observed alerts arrived in 191.238-206.574 ms, with no pending or dropped/rescanned events at shutdown and byte-identical restore. For the harness and its children together: 0.696 CPU-seconds, 15,294,464 bytes peak memory, 32,768 bytes block reads and 147,456 bytes block writes. Memory and I/O were read from live cgroup v2 files; unset systemd summary fields were not interpreted as zero. These are single-run measurements, not a disk-capacity stress test or long-run false-positive assessment. Two earlier instrumentation attempts did not produce passing evidence. See `M1_UBUNTU_VM_RESOURCE_RECEIPT.json` for exact counters, hashes and latency samples.

### Follow-up: updater lock lifetime (macOS push job 141842711388)

At 04c8798 the macOS push job failed the signed/unsigned rejection test: a sequential update reported COMMIT: update busy instead of the expected rejection category. The parallel PR macOS job passed; it does not override the failure. The log proves contention, not its origin. The updater now explicitly unlocks its owned file on every normal/error return after the publication scope. No busy retry, change to signature checks, or change to writer exclusion. New test checks exclusion before and after reacquisition; on Unix it holds a duplicate descriptor across the first guard's drop.

Windows host: fmt, Clippy with warnings denied, locked workspace tests and build passed; post-write audit/isolate reported zero pending/drops, six writes in 296-343 ms, matching restored SHA-256. Independent review and dedicated VM evidence from 9bbb93b do not attest this changed updater. Revalidate at the new SHA; no release or approval.

### Candidate 9254a67: dedicated Ubuntu recovery and resource gates

At product commit `9254a67f4a384b8217ce9e2936292e9d4d098a22`, the dedicated offline Ubuntu VMware guest ran the hash-checked candidate as an unprivileged user. The baseline six writes were 172.063-202.883 ms. Under a one-CPU quota, 384 MiB memory limit and zero swap allowance the six measurements were [200.496, 186.499, 194.826, 189.249, 200.955, 201.217] ms. Audit and quarantine both stopped with zero pending and zero drops/rescans; the restored content hash matched. Harness and subprocess cgroup: 754715000 ns CPU, 15306752 bytes peak memory, 32768 bytes block reads and 147456 bytes block writes. These are bounded fixture measurements, not steady-state agent costs.

In a separate update store on that guest, a tampered manifest was rejected with a signature error. Across a guest-initiated OS reboot, boot ID changed from ffcfceff-1929-4e07-b83f-e3932c606c40 to 585e0117-573d-4d01-995b-6596cced0ccf; seven store files remained byte-identical and IOC plus YARA detection still worked. This is a reboot check, not power-loss proof. Recovery serial SHA-256: `9ffde046426aeb246e2c8a8ab1b13c71076ddd6f47b52a3c43bd2c35e3ab7a4d`. Baseline monitor restart, inventory and macOS lock regression: PR #1 comment 7278582406. Three-platform contract PR run 46418461161 passed at the product SHA. Windows dedicated guest and macOS dedicated guest still lack acceptance at this revision. Independent review, five-source authorized intake, approved staging and human release authorization are not established by these tests.

### macOS CLI tier policy

The [platform evidence table](../M1_ACCEPTANCE.md) supersedes the dedicated macOS guest as a CLI M1 prerequisite, not as an observation. No dedicated Mac, interactive desktop, or real remote macOS staging install is claimed. Historical receipts remain scoped to their original SHA.

### Hosted-runner acceptance policy (2026-12-01)

The [platform evidence table](../M1_ACCEPTANCE.md) now designates GitHub-hosted Windows, Linux and macOS runners as the clean CLI acceptance environments. Dedicated guests and Windows Sandbox are supplemental. This change does not retroactively certify a guest, a standard-user session, a release build, power-loss recovery or kernel-crash recovery. Historical results retain their original scope.
