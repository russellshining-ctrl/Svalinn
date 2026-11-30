# Svalinn

跨平台 Rust 端點偵測工程。Task 1.1 只提供 workspace、型別與資料契約；此版本不能掃描檔案、判斷端點是否安全、更新情報或阻斷程序。

## 驗證工程
需要 rustup 及平台原生編譯工具（測試會編譯 SQLite）。從此資料夾執行：

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo run --locked -p edr-agent -- --version
```

本機隔離工具鏈的 PowerShell 設定（只改目前 shell，不需系統管理員）：

```powershell
$base = Join-Path $env:LOCALAPPDATA 'Svalinn\devtools'
$env:RUSTUP_HOME = Join-Path $base 'rustup'
$env:CARGO_HOME = Join-Path $base 'cargo'
$env:CARGO_TARGET_DIR = Join-Path $base 'target-task11'
$env:PATH = "$env:CARGO_HOME\bin;$env:PATH"
```

Core 的 parse_contract 僅檢查資料格式，不驗簽；不可將其結果當成可信情報。資料庫 schema 用於建庫，端點將需以唯讀模式開啟。CI 與本機測試狀態見 docs/TASK_1_1.md。

授權：MIT OR Apache-2.0；不適用於第三方情報的再分發權。
