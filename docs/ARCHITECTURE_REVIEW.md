# Svalinn — M1 開工審查（Task 0.0，2026-11-30）
產品名稱：Svalinn；工作目錄及六個 crate 的技術名稱維持不變。這是設計審查而不是可安裝版本。原三份規範不作覆寫。

## 起點與證據
只有三份規範，沒有 Cargo.toml、實作、測試或 CI。Git 根在上一層 New project，沒有 commit 或 remote；切勿將整個父目錄連同其他文件推送。建議日後獨立成庫，建立遠端需另批准。Windows 已發現 VS 2022 C++ Build Tools。環境、Git 原始結果及 registry 的版本、MSRV、license 見 PREFLIGHT_EVIDENCE.json；工具鏈後續實測另見 TOOLCHAIN_CHECK.txt。工程 fmt、clippy、test：NOT APPLICABLE（尚無 workspace）。其餘 M1 Gates 均無通過證據；三平台 CI、獨立審查、VM、實際發布：UNVERIFIED。

## 依賴及模組邊界
實查六個主要 API 的版本化 docs.rs：Scanner::set_timeout、Connection::open_with_flags、VerifyingKey::verify_strict、zstd 串流 Decoder、System::refresh_processes、Watcher::watch，見 SOURCE_CHECKS.json；文件存在不是整合編譯。crate 的宣告授權不涵蓋轉依賴、SQLite 或威脅資料，1.1 必須用解析後的鎖檔再審。候選 stable 1.100.1；YARA-X 1.25.0 與 sysinfo 0.40.4 宣告 MSRV 1.95。禁止以 MSRV 推論三平台通過。
core 只放型別及介面；scanner 與 updater 只依賴低層，規則預驗證用共同純函式，勿互相依賴；sensor → core；builder → core；agent 組合前三者。Linux 通知後端、macOS 事件合併及 Windows 分享模式各自需要 runner 和端點測試。1.1 起設唯讀 CI，禁止 PR 取得發布秘密。

## 更新契約提案（須批准）
MANIFEST_V1_PROPOSAL.json 是提案而非生效 schema。檔案上限 64 KiB；sig 是 64-byte raw，預配的公鑰是 32-byte raw；先驗原始 bytes，再嚴格解析 UTF-8 JSON，拒重複 key、未知欄、非法時間。序號 1..2^53−1，必須嚴格遞增；built_at <= now < expires_at，無可靠時鐘回報錯誤，不默認信任。artifact 名單、SHA-256、小寫 hex、大小見 schema；不允許任意 URL。HTTPS 固定來源、禁止跨源重新導向；總時限提案 60 秒，壓縮檔各 64 MiB、總解壓 512 MiB、規則 1024 檔/每檔 1 MiB。tar 僅限相對普通 .yar，拒跳脫、連結、裝置、重名及 Windows 特殊路徑。錯誤分類 SIGNATURE / FORMAT / ROLLBACK / EXPIRED / LIMIT / INTEGRITY / RULES / COMMIT；拒絕不得修改 active state。
持鎖直至 commit；同卷 staging 驗 SHA、長度、SQLite 唯讀 integrity_check、五表/索引/schema/sequence、規則編譯；先持久化版本目錄，再切換同一份 state.json。讀者固定單一快照，保留舊版至讀者釋放。簽章失敗不得使用原始碼 fallback；預編譯資產版本不合則僅用已驗證原始碼。state 遺失但已有已安裝版本時停止並要求恢復；不可從 0 自動啟動。刪除孤立 staging 不得推進序號。高風險：rename 不等於斷電耐久；分別驗證 Windows / POSIX。測試每個持久化點故障、兩更新者、一舊讀者、有效簽章舊包、錯 hash/過期/損毀包；不以普通程序重啟代替斷電實證。

## 情報、資料庫與隱私
保留來源/原 ID/時間/授權，五表不得以 CVSS 0 代缺值。建議額外資料關聯表示來源、aliases、explicit versions、範圍類型和不支援原因；扁平化 NVD 條件會製造假陽性。建議先只支援 Cargo/npm 生態相符的明確版本及 OSV SEMVER 區間（introduced 含、fixed 不含、last_affected 含，0 表示開端）；GIT、未實作的 ECOSYSTEM、版本不可解析、缺生態或平台一律 unknown 附原因。CPE 先只接受無邏輯組合、具確切 vendor/product/version 的單一正向匹配；其他不聲稱安全。KEV 以確定 CVE 別名增補，不拿 KEV 缺項作安全證據。IOC 分類正規化、查詢時檢查到期；domain/IP 不宣稱有對應遙測。禁止記錄完整命令列或檔案內容。
OSV、NVD、KEV、MalwareBazaar、ThreatFox 的線上可用性與再分發權分別評估；官方網站可達不代表取得再分發權。NVD 分頁、429/Retry-After、有界退避；公布配額需在 1.5 前核實。abuse.ch 僅 Auth-Key header；未獲條款確認的資料只做本地 fixture，不發布。YARA 規則另行記錄著作來源及授權。不向情報服務提交主機軟體清單。

## 階段、測試與決策
1.1 六 crate、SQL/schema、三平台 CI → 1.2 updater → 1.3a IOC/YARA、1.3b 版本 → 1.4a 離線 builder、1.4b sensor → 1.4c CLI E2E → 1.5 受保護 staging → 1.6 獨立審查及 VM。各 gate 需獨立證據。優先離線：臨時金鑰、無害命中檔與正常對照、有效簽章舊序號、未知版本、監控事件遺失及 JSONL 重啟持久性。VM 報告記錄 OS、硬體、檔案大小、重複次數、p50/p95、漏報/誤報分母及 CPU/RAM/磁碟。≤1 秒是受控工作負載目標，不是保證。禁止使用真實惡意樣本。發布 job 限受信任 ref、最小寫權限、互斥、人工 environment approval；資料授權和 staging 未驗前不得正式發布。
**下一步批准事項**：確認 manifest/限額、版本比對子集，以及 Svalinn 獨立成庫的安排。依啟動文件，本次在 0.0 停止，不自動建立 workspace、commit 或發布。若未提供遠端 runner，1.1 可做本機測試但不得報三平台通過。
