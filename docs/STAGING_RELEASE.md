# Svalinn M1：staging 發布演練與啟用條件

**狀態：本機演練通過；未推送 workflow，沒有遠端 run、tag、release 或環境核准證據。**

每六小時的工作只讀取 KEV / OSV、驗證簽章測試及執行無害演練；不發布、不讀取長期私鑰。手動 dispatch 預設也不發布。建置參數 publish_fixture 明確開啟時，才可能進入另一個 job。這個 job 只處理 CC0 合成 fixture，不能當成真實情報更新服務。

啟用前由維護人員核對：

1. 使用指定 repository 的受保護 main；審查 workflow、所有被執行的程式與鎖檔。保護 staging tag namespace、禁止改寫或刪除，依儲存庫支援啟用 immutable releases。workflow 自身不建立保護規則，也不保證管理員不能改寫 release。
2. 建立受保護的 svalinn-staging environment，限制到 main，要求獨立審查者批准、禁止自行批准／繞過。僅在該環境配置專用的 STAGING_FEED_SIGNING_SEED_B64（32 bytes 的 Base64）及獨立保管、核對後配置的 STAGING_FEED_PUBLIC_KEY_B64。不得使用正式簽章金鑰，也不要把金鑰貼到聊天或 issue。
3. 首先以 publish_fixture=false 實跑。本機通過與靜態 lint 不等於遠端執行、權限或審查通過。
4. 獲對應階段批准後才要求測試發布。workflow 檢查本 run 的獨立人類 environment 核准，以及既有 staging tag 序號；採用本 workflow 的 run_number，拒絕重跑發布及覆寫。私鑰只在簽章步驟可用，builder 接收私有暫存檔而非命令列上的金鑰。與正式端點使用不同的 store/key。
5. 保留 run ID、commit SHA、審查證據、tag、資產清單、下載雜湊與端點更新結果。先比較草稿下載，再轉為 prerelease，最後重新下載驗章安裝。若草稿階段或公開後驗證失敗，標為失敗；不要刪 tag 重用相同序號。流程不自動清理遠端失敗物件或宣告回滾；必要時由維護者處置。GitHub CLI 下載再以本機目錄安裝，不等於端點直接從私有 GitHub URL 更新的驗收。

本機重現：`python tests/staging_rehearsal.py <native-bin-directory>`。程式不接觸 GitHub、不取用長期金鑰。正例實測簽章、安裝序號 73、無害 marker 雙命中與五個允許資產；負例測試不相符公鑰、重複輸出、核准與序號守門。原始輸出見 STAGING_REHEARSAL.log；actionlint 靜態檢查見 STAGING_WORKFLOW_LINT.log。

## 端點直接讀取 staging release
新命令：`svalinn --store PRIVATE_STAGING_STORE update --feed github-release:svalinn-staging-N --public-key STAGING_PUB_FILE`（N 替換為正整數序號）。公鑰是獨立配置的原始 32 bytes，不從 release 下載。私有庫另須在**該更新程序**的環境供應只讀的 SVALINN_GITHUB_TOKEN；不使用命令列 token，也不默認取用 GH_TOKEN。不要把 token 或私鑰貼入聊天。

此來源固定到 russellshining-ctrl/Svalinn，拒絕草稿、正式版、標籤不符、資產重名、重複 ID 及不完整下載清單。僅向固定 GitHub API 主機提交 token。若資產回應為 302，只允許一次到指定 GitHub 資產 CDN 的 HTTPS 跳轉，重新建立不含 token 的請求。下載仍受現有大小／時限、簽章、artifact hash、防回滾與 SQLite/YARA 驗證約束，簽章內序號必須等於指定標籤序號。舊的 HTTPS 目錄模式仍不接受跳轉。

啟用遠端驗收時，另行配置 repository variable STAGING_ENDPOINT_PUBLIC_KEY_B64，應從獨立渠道核對 staging 公鑰。新增的 endpoint job 僅具 contents:read，不在簽章環境中執行；它直接從已發布的 staging tag 更新全新 store，再確認無害 marker 雙命中。仍需真實、獲批准的遠端 run；公開專案的 checksum 傳輸測試不算本專案的私有 release 驗收。
