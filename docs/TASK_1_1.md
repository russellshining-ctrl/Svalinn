# Svalinn — Task 1.1 驗收（2026-11-30）

**Windows 本機 PASS；三平台 CI UNVERIFIED；整體 Gate 尚未通過。** 未進入 Task 1.2。

- 已執行 git init -b main，git rev-parse --show-toplevel 指向本目錄；git remote -v 無輸出。未 stage、commit 或 push，未變更父層 repo。
- 六個 Cargo workspace 成員、固定 Rust 1.100.1、Cargo.lock、雙授權文件。core 含 telemetry/inventory、alerts、manifest wire types 與 traits。其他 crate 僅划出邊界，agent 預覽只支援 --version。
- 已落地核准的 manifest schema；嚴格解析器限制格式，不能替代簽章、時鐘及防回滾驗證。SQLite DDL 涵蓋五表、複合索引、外鍵、型別與資料檢查；未實作端點讀取或資料建庫。
- Windows 實測：cargo fmt --all -- --check、cargo clippy --locked --workspace --all-targets -- -D warnings、cargo test --locked --workspace 均 exit 0。測試：5 個核心契約、2 個 SQLite，無失敗。cargo run --locked -p edr-agent -- --version 輸出 Svalinn 0.1.0 (workspace preview)，exit 0。
- 初次 cargo check 嘗試在文件目錄建立 target，被系統拒絕（OS error 5）；只改本機 CARGO_TARGET_DIR 至使用者開發工具目錄，沒有修改防毒/安全設定。初跑的未使用依賴警告已藉刪除多餘宣告處理，未放寬 lint。TASK_1_1_WINDOWS.log 的 Final accepted run 段為交付版本的原始輸出；該次驗證離線執行。
- Cargo.lock SHA-256: 6506BEE4C53BC255B0C584A57F01EEB0CFE5408547BCE61A73C6D547A02BCA1A。TASK_1_1_DEPENDENCIES.csv 是已解析第三方套件的 metadata，並非完整授權法律審核。
- CI 已配置唯讀權限、Windows/Linux/macOS 矩陣及三項檢查。沒有遠端 runner 證據，因此本機 PASS 不等同三平台 PASS。下一步：在另行批准的 GitHub repo 執行 CI、收集三個成功 job，再批准安全更新器實作。
