# Svalinn Task 1.3b — CVE / CVSS / KEV 離線比對

## 範圍與重跑

前置證據：TASK_1_3A.md 及 TASK_1_3A_WINDOWS.log。此階段只做被動、唯讀的已安裝套件比對；不連接外部漏洞源、不探測主機。新入口是 edr_scanner::vulnerability::assess(store, package)，使用 updater 已提交的單一版本。結果含情報序號、逐公告判定、覆蓋限制；僅 Affected 可轉為 Vulnerability Alert。

| 情況 | 實作及驗收案例 |
|---|---|
| Cargo（包括 crates.io 別名）／npm | 先按生態及精確套件名稱配對，不跨生態借用同名產品。SEMVER 區間按 precedence 比較，不使用字串排序。 |
| OSV 範圍 | introduced 包含起點；0 為無下界；fixed 不含端點；last_affected 含端點。無結束事件表示開放上界。包含預發行版、build metadata 及數字 9/10 的邊界測試。 |
| 明確版本清單 | 一列一版；嚴格 SemVer 驗證後逐字比對，包括 build 字串。不會從清單的最小、最大版本推斷中間版本。 |
| 正向 CPE | 僅支援已正規化的單一 CPE_EXACT，vendor、product、版本皆為限定 ASCII literal，逐字比對。不同 vendor 不視為同一產品。 |
| 無法判定 | GIT、ECOSYSTEM、複合 CPE、倒置區間、不可解析版本、缺少平台等有原因；不能歸屬產品的條件另外報數。零候選不代表安全。 |
| 公告聚合與來源 | 同一公告的獨立正向列按 OR 聚合：命中優先，其次 unknown，最後才是 outside。保存各列理由、原始 ID、來源、時間、授權、CVE、兩個 CVSS 分數及 KEV 欄位。NULL 不轉為 0。 |

**資料契約：** 這不是原始 PURL/CPE 字串解析器，也不是 NVD 配置邏輯引擎。輸入為既有 schema 的正規化資料；上游不得把 AND/NOT 或平台限制拆成獨立正向列，應保存 unsupported_reason。本階段不新增 CVE 別名或遠端 KEV 關聯，也不把未列入 KEV 當作安全。OutsideAffectedSet 僅針對該公告在本情報版本記錄的已知條件。

**變更：** scanner 的 vulnerability.rs、新增公開模組、scanner 的 semver 依賴及 Cargo.lock；cases/vulnerability.rs 透過既有 SQLite 測試快照驗收。無 schema 遷移。移除本功能不需要還原或改寫情報庫。

**平台與限制：** 本輪工作樹未提交或推送；Linux/macOS、獨立審查、大型資料庫效能及真實 feed 整合均 UNVERIFIED。請勿用 Task 1.1 的 CI 代替。下一 Task 為 1.4a 離線情報建庫，未自動開始。

**Windows：PASS。** fmt --check、Clippy（-D warnings）、完整 workspace 測試皆 exit 0；共 24 項通過，其中 5 項為本階段新增的多情境測試。命令與輸出見 TASK_1_3B_WINDOWS.log。
