# Svalinn Console：桌面審批（M2.5）

這一版只做待審檔案隔離提案。Console 不會啟動 daemon，也不會直接隔離、還原或讀寫提案日誌。它用目前使用者身分啟動你指定的可信 Svalinn CLI，透過原有本機私有 IPC 執行 `proposals`、`approve` 或 `reject`。不需要提升權限，沒有外部服務或新增的監聽埠。

## Windows 啟動

需要 Python 3.10 以上（含 Tk）、已編譯的 Svalinn，以及已啟動並監看測試目錄的 daemon。先依 README 的 PowerShell 示範初始化離線情報庫並啟動監控。使用同一個帳戶，在**另一個 PowerShell** 從 repo 根目錄執行：

```powershell
python scripts/build_console.py "$env:TEMP/svalinn-console.pyz"
$bin = if ($env:CARGO_TARGET_DIR) { Join-Path $env:CARGO_TARGET_DIR debug } else { 'target/debug' }
$agent = (Resolve-Path (Join-Path $bin 'svalinn.exe')).Path
$store = (Resolve-Path (Read-Host '輸入 daemon 使用的完整 store 路徑')).Path
python "$env:TEMP/svalinn-console.pyz" --agent "$agent" --store "$store"
```

也可從根目錄直接執行 `python console --agent ... --store ...`。只指定你信任的執行檔絕對路徑，不要選用來自受監控目錄的程式。封裝檔不含 Python、Rust 執行檔、情報庫或私鑰。沒有 daemon 或 store 不正確時，先核對路徑並啟動服務，再按「重新整理」；連線失敗不代表沒有待審項目。

## 審批流程

1. 按「重新整理」。清單是本次快照，不會自動更新；單次最多 100 筆。「100+」表示已達回傳上限，不能判定總數。
2. 選取提案，先看檔名、「這個檔案有什麼風險？」和兩種選擇的後果。掃描警報不等於已感染；目前提案沒有提供是哪個規則或指標命中，畫面不會猜測。需要進一步核對時，下方仍列完整 SHA-256、提案 UUID 和原因碼。檔名可能跳脫或截短，**不是完整路徑**；同名或來源不明時，先向提供者或 IT 人員核實，不要為了測試而開啟它。
3. 按「移至隔離區」或「保留原檔」會開啟確認視窗，先說明你所選動作對該檔案的影響。隔離可能讓依賴檔案的程式暫時無法使用；拒絕此次隔離則不移動檔案，但並非認定安全。只想稍後決定，請取消或關閉確認視窗：此時不會提交決定，既有提案仍受原來的期限限制。明確確認時才將所選 UUID 交給 agent；回覆須匹配 UUID 和動作。
4. 成功後重新讀取提案。目標已變更、過期或狀態不明時，舊清單不能再操作。Console 不會重送決定；回覆不明確時，先重新整理並核對 daemon 紀錄，不要將連線錯誤當作操作一定沒有執行。
5. 未識別的提案保留技術摘要但不能處置。警報總覽、隔離庫瀏覽及還原不在這一版的 GUI 範圍。

## 語言與工具

介面共 16 個選項：English、繁體中文、简体中文、日本語、한국어、Deutsch、Français、Español、Italiano、Português (Brasil)、Nederlands、Polski、Svenska、Türkçe、Українська、Bahasa Indonesia。右上角切換後，標題、提案說明、按鈕和下一個確認視窗都會使用所選語言；檔名、雜湊、UUID 和原因碼仍保留原文。

| 語言選項 | 清單標題 | 隔離按鈕 | 僅這次啟動時指定 |
| --- | --- | --- | --- |
| 简体中文 | 待审提案 | 移至隔离区 | `--lang zh-Hans` |
| 繁體中文 | 待審提案 | 移至隔離區 | `--lang zh-Hant` |

一般啟動不用加 `--lang`。選單會記住上次選擇（Windows：`%LOCALAPPDATA%/Svalinn/console/language.txt`）；首次啟動才依系統語言選擇，不支援的語言用英文。若捷徑固定帶有 `--lang`，每次開啟都會優先使用該參數，移除後才會沿用上次選擇。設定目錄不能寫入時，只能在本次使用期間保留選擇。

## 驗證紀錄（2026-12-01）

- Windows 本機，Python 3.12 / Tk 8.6；封裝契約 8 項通過，涵蓋中文書寫系統與地區標籤、語言偏好和明確覆寫。桌面測試以同一筆提案逐字比對兩種中文的標題、風險說明、按鈕及確認問題，不只檢查選單名稱。
- 真實桌面元件 + 真實 daemon + 本地簽章無害 fixture：離線與空清單可區分；重新連線成功；16 語切換保留同一提案；取消不提交、拒絕保留原檔、核准後隔離內容與原始位元組一致。確認視窗開啟後改寫目標，daemon 回覆 `TARGET_DRIFT`，GUI 停止操作，變更後的檔案仍在原處。
- 依序通過 `cargo fmt --all -- --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo test --locked --workspace`。未變更 daemon 或 IPC。
- 原生 Linux/macOS GUI、遠端三平台 CI、輔助科技及所有字型組合：**未驗證**。本次沒有製作簽章安裝程式或發行正式版本。

從 repo 根目錄重跑（將最後一行的執行檔路徑換成本機實際位置；桌面測試需要圖形工作階段）：

```powershell
python scripts/build_console.py "$env:TEMP/svalinn-console.pyz"
python tests/console_contract.py "$env:TEMP/svalinn-console.pyz" -v
python tests/console_desktop.py "$env:TEMP/svalinn-console.pyz" "$agent"
```
