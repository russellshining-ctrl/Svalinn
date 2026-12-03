# Svalinn

Svalinn 是一套在本機運作的開源端點偵測與鑑識工具。你可以用它回答三個問題：**哪個檔案或程序觸發了警報？前後發生了什麼？我需要採取行動嗎？** Rust 背景服務負責偵測和記錄；桌面 Console 透過本機 IPC 顯示證據，讓你決定是否處置。

**命中不等於感染，也不會自動隔離。** Svalinn 觀察檔案寫入後的活動，不會在程式執行前攔截，也不能取代防毒軟體。隨附的簽章情報僅供離線示範。

## 快速開始：讓 AI Agent 直接幫你安裝

在**有權操作你本機終端機**的 AI Agent 開啟對話，把下面整段貼給它即可。不必先下載原始碼。純網頁聊天或雲端沙盒只能在自己的環境執行，不能替你的電腦安裝。

```text
請直接在這台電腦安裝並驗證 Svalinn M2 開發版，不要只列步驟。

1. 辨識 Windows、Linux 或 macOS。從 https://github.com/russellshining-ctrl/Svalinn.git
   取得 codex/m2-dev 到全新的使用者私人目錄，記下 commit SHA。不要覆寫既有安裝或工作樹。
2. 閱讀該版本的 README.md、AGENTS.md 和 rust-toolchain.toml。檢查 Git、Rust、原生編譯工具，
   以及桌面介面所需的 Python 3.10+ 和 Tk。若缺少依賴，先告訴我缺什麼、如何安裝；
   未經確認，不要提權、安裝系統套件或修改系統設定。
3. 在專案根目錄執行 cargo build --locked --workspace。將同一次建置的 svalinn、
   svalinn-validate、svalinn-scan-worker 一起放入新的私人安裝目錄（Windows 含 .exe）。
   用 scripts/build_console.py 將 svalinn-console.pyz 打包到同一目錄。不需要加入系統 PATH。
4. 使用剛安裝的執行檔、新建的測試 store，以及 repo 隨附的簽章示範情報和測試公鑰，
   依 README 的離線示範，只掃描新建的無害 demo.txt。確認輸出同時包含 IocHit 和 YaraMatch；
   再用 Python 執行已安裝的 svalinn-console.pyz --help。沒有圖形環境就標明 GUI 未驗證。
5. 回報版本 SHA、安裝與測試資料的完整路徑、實際驗證結果，以及我下次啟動 daemon、
   開啟繁體中文 Console、停止服務及移除本次安裝的命令。不要把「編譯成功」當作「掃描通過」。

本次只安裝和驗證：不要設定開機自啟、掃描真實使用者資料、啟用主機網路隔離，或代我核准提案。
```

**怎樣算裝好？** Agent 應交回你能直接使用的啟動命令，以及同一個測試檔的兩個命中結果。這只證明本機安裝能載入示範情報並掃描，不代表已啟用常駐防護。

## 可以做什麼？

| 你想做的事 | Svalinn 如何協助 |
| --- | --- |
| 檢查剛下載的檔案 | 用 SHA-256 指標及 YARA 規則比對。可掃單一檔案、資料夾、本機磁碟，或快速檢查常見落地位置；每日或每週排程使用 UTC，由背景服務執行。 |
| 弄清楚為什麼有警報 | 從首頁查看近期警報，再到鑑識時間軸查看相關程序、網路或組態事件。內建行為規則與 Sigma YAML 規則可標記 ATT&CK 技術；同一事件鏈的重複告警合併審查。 |
| 決定是否隔離 | 在待審清單核對檔案、原因及 SHA-256。選「保留原檔」只拒絕這次處置，不代表檔案安全；取消確認視窗則不提交決定。 |
| 回查歷史或管理誤報 | 遙測預設保留 90 天；磁碟配額不足時會先回收舊資料。誤報回饋不會自動放寬規則。經核准的白名單只抑制符合脈絡的評分，不停止記錄。 |
| 核對情報與套件漏洞 | Console 可檢視已安裝的情報與更新設定。端點驗證簽章後才啟用更新；`scan-vuln` 可比對 Cargo／npm 鎖檔，未知版本不會被當作安全。 |

## 離線示範：掃描 → 查看命中 → 保留原檔

以下使用 **Windows PowerShell**，從專案根目錄執行。需要 Rust（版本見 [rust-toolchain.toml](rust-toolchain.toml)）與原生編譯工具；桌面介面另需 Python 3.10+、Tk 和圖形工作階段。**示範只建立一個新目錄及無害文字檔，不必開啟主機網路隔離。** 首次編譯可能需要下載依賴；下列掃描使用本地情報，不需連線查詢。

**1. 建置並掃描。** 保留同一個建置目錄裡的 `svalinn`、`svalinn-validate` 與 `svalinn-scan-worker`，不要只複製主程式。

```powershell
cargo build --locked --workspace
$bin = if ($env:CARGO_TARGET_DIR) { Join-Path $env:CARGO_TARGET_DIR debug } else { 'target/debug' }
$agent = (Resolve-Path (Join-Path $bin 'svalinn.exe')).Path
$demo = Join-Path $env:LOCALAPPDATA ("Svalinn/demo-" + [guid]::NewGuid())
$store = Join-Path $demo store
$inbox = Join-Path $demo inbox
$vault = Join-Path $demo vault
New-Item -ItemType Directory -Path $inbox,$vault -Force | Out-Null
& $agent --store $store update --feed docs/TASK_1_4A_DEMO/feed --public-key docs/TASK_1_4A_DEMO/fixture.pub
$sample = Join-Path $inbox 'demo.txt'
[IO.File]::WriteAllText($sample, 'SVALINN-OFFLINE-DEMO-14A')
& $agent --store $store scan-file $sample
```

預期會看到 `IocHit` 與 `YaraMatch`。這是同一個測試檔命中兩種依據，不是兩個受感染檔案。單次 CLI 掃描只回報結果；要體驗待審提案，請做下一步。

**2. 啟動服務。** 在同一個視窗執行下列命令，保留印出的兩條路徑。看到 `ready` 後讓服務繼續執行。

```powershell
Write-Host "agent: $agent"
Write-Host "store: $store"
& $agent --store $store daemon $inbox --quarantine $vault
```

**3. 開啟 Console。** 在專案根目錄開啟第二個 PowerShell，貼上剛才印出的路徑（不含標籤與引號）：

```powershell
$agent = Read-Host 'agent 的完整路徑'
$store = Read-Host 'store 的完整路徑'
python -B console --agent "$agent" --store "$store" --lang zh-Hant
```

在「掃描」分頁選擇**個別檔案**，指定示範目錄的 `inbox/demo.txt`，開始掃描。完成後進入待審清單，核對提案並確認「保留原檔」：提案不再待審，檔案仍在原位。完成後可在第一個視窗按 Ctrl+C 停止服務。Console 支援 16 種語言，繁體中文與简体中文可分別選擇。

## 平台與安全邊界

- **Windows、Linux、macOS 共用掃描、排程、審批與 Console，但感測範圍不同。** Windows 在可用時取用 ETW；Linux／macOS 主要依靠程序輪詢、檔案通知及連線快照。短命程序可能漏報，遙測缺口不能解讀成「沒有發生」。詳見[三平台支援表](docs/M2_9_PLATFORMS.md)。
- **掃得到，不代表可隔離。** 持續監控只看指定目錄的直接子檔，不會在啟動時回掃歷史。即使手動掃描範圍更大，檔案隔離仍限於受信任監控目錄內的合資格檔案。隔離庫須與其同卷、彼此分開且只供同一使用者使用；復原會核對雜湊，不覆寫已存在的目的檔。
- **審批紀錄與遙測歷史是兩種資料。** 審批帳本以雜湊鏈、簽章及分離的檢查點偵測竄改；用來查時間軸的 SQLite 不是簽章帳本。請保護服務帳戶、金鑰與資料目錄，勿把「可偵測竄改」當成「無人能修改」。
- **主機網路隔離預設關閉。** 需符合平台條件並明確確認，設有自動回滾期限，保留 loopback 與本機 IPC。一般未受管理的 macOS 不提供此功能；不要在只能遠端登入的主機上首次試用。

## 延伸閱讀與驗證

- **使用 Console：** [審批操作與語言](docs/M2_5_CONSOLE.md) · [首頁警報儀表板](docs/M2_6_DASHBOARD.md) · [手動與排程掃描](docs/M2_7_SCANS.md)
- **調查與部署：** [事件鏈、資料保留與網路隔離](docs/M2_8_FORENSICS.md) · [平台先決條件與限制](docs/M2_9_PLATFORMS.md)
- **建置與開發：** [情報來源與本機簽章演練](docs/INTEL_BUILDER.md) · [M1 平台驗收證據](M1_ACCEPTANCE.md) · [三平台 CI 定義](.github/workflows/ci.yml)

從專案根目錄重跑 Rust 驗證：

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

程式碼可依 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 使用。程式碼授權不包含第三方情報的再分發權。
