# SentinelTrace v1.1.0 便攜版、MCP 及 Webhook

**解壓縮整個 Windows x64 ZIP，在可寫入的本機資料夾開啟 `sentineltrace-desktop.exe`。** 左側「整合設定」可產生客戶端設定、預覽通知及核對實際資料位置。預設顯示示例，沒有啟動監察、開放連接埠、登記 AI 客戶端或發送通知。

[桌面操作](DESKTOP.md)　·　[歷史調查](HISTORY.md)　·　[Webhook 預覽](Preview/Webhook.png)　·　[JSON Schema](Webhook.schema.json)　·　[測試紀錄](VERIFICATION.md)

## 使用便攜版

| 檔案或路徑 | 用途 |
| --- | --- |
| `sentineltrace-desktop.exe` | Windows 桌面版。一般權限啟動，完整時間線及原始封包收集另需 UAC |
| `sentineltrace.exe` | CLI、MCP stdio 伺服器及 Webhook 發送器。毋須開啟 GUI |
| `SentinelTrace.portable` | 保留在兩個程式旁邊。程式只檢查標記是否存在，檔案內容不能指定其他位置 |
| `Data\history.secure.sqlite3` | 新歷史庫使用 SQLCipher。使用者建立密碼後才可儲存，包含封存的原始封包 |
| `Data\history.sqlite3` | 原有明文庫。只有這個檔案時仍可開啟，轉換後不自動刪除 |
| `Data\settings.json` | 選擇儲存的非機密偏好，欄位詳見 [資料保護指南](PROTECTION.md) |
| `Data\WebView2` | 桌面版指定的瀏覽器資料目錄，可能包含快取。系統政策或外部 WebView2 環境設定可能覆蓋路徑 |

- 程式從 EXE 所在的資料夾計算位置。保留整套檔案及聲明。可使用本機磁碟或可寫入的移動磁碟。請避開網絡磁碟、共用、唯讀及自動同步目錄。程式會拒絕便攜資料夾、預設資料庫或 WebView2 根目錄的重新解析點。
- 正式 Windows 版靜態連結 C Runtime、SQLCipher 及 libcrypto。桌面版使用電腦已有的 [Microsoft Edge WebView2 Runtime](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution)，ZIP 沒有附帶或安裝瀏覽器。缺少它時可獨立使用 CLI。日常使用毋須 Rust、Python、Node.js、Npcap、常駐服務或安裝程式。
- 搬移前先關閉兩個 EXE、所有使用此工作區的 MCP 客戶端及其他資料庫讀取程式。等 [WebView2 完成釋放檔案](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/user-data-folder)，再複製整個資料夾。保留舊副本，確認歷史庫可重開。重建 MCP 客戶端的絕對路徑。各擷取主機請分開保存歷史庫，避免跨機錯配。
- 便攜模式只控制程式預設資料位置。手動指定 `--db FILE`、匯出檔、規則及外部情報包按所選位置使用。Windows、檔案對話框及客戶端可能另外保留最近活動或快取。分享軟件時請用原裝 ZIP。
- 沒有標記的開發版可把 `--portable` 放在桌面版第一個參數。一般模式沿用 `%LOCALAPPDATA%\SentinelTrace`。舊庫不會自動搬移。需要沿用時，先備份再以 `--db` 選擇。初次測試請使用副本。

```powershell
# 只顯示位置，不會建立資料庫
.\sentineltrace.exe --portable

# 檢查 EXE 並建立或測試 Data 的讀寫。只短暫建立小型測試檔
.\sentineltrace.exe --portable check

# 已有加密庫時，經私密標準輸入或程序環境提供密碼，見資料保護指南
.\sentineltrace.exe --db '@portable' sessions
.\sentineltrace.exe --db '@portable' verify
```

## MCP 連接 AI 客戶端

### 桌面限時分享

1. 到「整合設定 → MCP 伺服器」。選擇「桌面限時分享 · Codex MCP」，按「Codex TOML」。首次登記或搬移後，將設定合併到客戶端。避免重複同名區段。若本機已登記，先用 `codex mcp get sentineltrace` 檢查路徑。
2. 新開 Codex 工作階段。未授權時可列出內置規則，`sentineltrace_list_sessions` 回覆 `sharing=false` 及空清單。試問「用 SentinelTrace 的 source=demo 查詢 ST-007 告警，列出事件序號」。示例只在記憶體建立，查詢示例須明確指定 `source=demo`。
3. 在**同一套 EXE** 開啟桌面版，建立或解鎖加密庫。封存記錄後，輸入 1 至 20 個工作階段 ID，或按「填入歷史勾選」。只有需要情報比對時才勾選該項。核對確認框後開始計時。試問「用 SentinelTrace 列出獲分享的工作階段，按分數列出告警和可覆核證據。不要使用示例」。
4. 在頁底按「停止 MCP 分享」，或在「資料保護」上鎖。關閉視窗或 15 分鐘後亦會停止。未來查詢不再獲授權，已交付的結果可能仍由客戶端或模型服務保留。分享期間，**同一 Windows 帳戶可啟動這套 CLI 的其他客戶端**也可能查閱分享範圍。只在可信裝置使用。
5. 桌面程序保留唯讀連線，只傳回精簡結果。CLI 與 GUI 使用限制本機連接的 Windows 具名管道及同目錄程式路徑檢查。沒有傳送密碼、完整事件本文、封包 bytes 或資料庫檔案。暫存路徑、程序名稱或筆記仍可能出現在使用者自行選擇的其他匯出或詳細模式。

### 獨立模式

- 選「內置示例」會產生 `--mcp --demo`，無須開啟桌面版。可查閱三份示例及詳細欄位。最高分為 80，規則 ST-003，對應 T1486。另有 39 個封包配對。
- 選「直接讀取 SQLite 歷史庫」會產生 `--mcp --db FILE --sessions 1,2` 一類的設定。讀取加密庫須在啟動時由可信程式提供 `SENTINELTRACE_DB_PASSPHRASE`，不應放在 TOML、命令列或記錄內。直接讀取的權限持續至該 MCP 程序結束，桌面上鎖無法撤回。需要限時或避免傳遞密碼時請用桌面分享。
- 直接模式可用「選擇情報包」加入本機 JSON、CSV 或 YAML 的絕對路徑。客戶端下次啟動時重新讀取該檔案。啟用文字及詳細欄位會增加資料披露。

以下範本的資料夾需換成實際位置。客戶端直接執行程式，每個參數分開傳入。`--mcp` 等候標準輸入，直接雙擊 CLI 不會開啟對話介面。

```json
{
  "mcpServers": {
    "sentineltrace": {
      "command": "D:\\Tools\\SentinelTrace\\sentineltrace.exe",
      "args": ["--mcp", "--demo"]
    }
  }
}
```

[Codex MCP 設定](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)可使用以下 TOML。這個例子只連接桌面分享功能，不包括任何密碼或預授權階段。

```toml
[mcp_servers.sentineltrace]
command = "D:\\Tools\\SentinelTrace\\sentineltrace.exe"
args = ["--mcp", "--desktop"]
```

**直接讀取的範圍**　手寫 `--db FILE` 若省略 `--sessions`，客戶端可讀整個選定資料庫。預設可見數量、時間、PID、事件類別、規則、分數、範圍內配對及證據序號。`--details` 另開放截短的文字欄位、標籤、檔案路徑、程序名稱、端點、指標值、已儲存的 SHA-256 及 `q` 關鍵字查詢。配對查詢先限制關聯工作階段，才按 PID 或文字篩選。即使精簡欄位也可能敏感，客戶端可將結果轉交模型供應商。MCP 權限不限制客戶端本身已有的其他工具或檔案權限。

| 工具 | 用法 |
| --- | --- |
| `sentineltrace_list_sessions` | 列出可讀工作階段、覆蓋限制及評估狀態 |
| `sentineltrace_search_events` | 按 `session`、`seq`、`category`、PID、協定、端口、時間、分數、規則、處置或配對搜尋。時間為 Unix 微秒，首尾均包括在內 |
| `sentineltrace_alert_evidence` | 先搜尋 `category=alert`。用該行 `sid` 作 `session`，再傳入 `pos`。核對原記錄摘要，讀取觸發事件、程序及相關證據。`pos` 是封存位置，與原事件 `seq` 不同 |
| `sentineltrace_inspect_profile` | 讀取單一工作階段已儲存的檔案評估，沒有評估時回覆 `available=false`。不掃描執行中的程序 |
| `sentineltrace_list_rules` | 查閱七條內置規則、ATT&CK 對照、合理用途及覆核方向 |
| `sentineltrace_related` | 對 2 至 20 個指定 ID 找出重複指標。相同內容重複匯入不當成兩份獨立來源 |
| `sentineltrace_hunt` | 使用 `--intel FILE`、內置示例或已允許情報比對的桌面分享。核對 1 至 20 份原始記錄，列出最多 256 組，每組最多 6 個樣本 |

清單可用 `offset` 及 `limit`，每頁預設 20，最多 50。直接模式的範圍按啟動設定固定。搜尋和清單讀取索引，並未每次重新驗證整個資料庫。需要核對全庫時，請用 `--db FILE verify`。工具沒有任意 SQL、任意讀檔、寫入、匯出、監察控制、發送通知或命令執行介面。記錄中出現的指令、連結及名稱均應視作未受信任的資料。

傳輸使用 [MCP stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)。每行一個 UTF-8 JSON-RPC 2.0 訊息，輸入上限 64 KiB，標準輸出只寫協定訊息。支援 2025-11-25 等版本的初始化流程及 [2026-07-28 探索及逐次請求](https://modelcontextprotocol.io/specification/2026-07-28/server/discover)。沒有 HTTP MCP 端口。關閉客戶端的標準輸入即結束程序。

## Webhook 發送摘要

**先預覽**　在「整合設定 → Webhook」按「預覽摘要」。不需要網址，也不會發出網絡請求。已有接收端時輸入 URL，可加 HMAC 密鑰，按「套用設定」。視窗只顯示主機來源，套用不會發訊息。「傳送測試」只送 `sentineltrace.test`。「傳送此摘要」會使用剛才預覽的單一快照，傳送後需重新預覽。變更工作階段或接收端會清除先前預覽。設定只在這個視窗保留。

| 自動傳送模式 | 行為 |
| --- | --- |
| 只限手動 | 預設。載入、監察或封存不會自動通知 |
| 有命中時 | 有有效告警，或本次使用的情報包有 IOC 或 Sigma 命中才通知。只含已抑制的告警不會觸發 |
| 每次完成後 | 每次正常完成且有可用記錄的即時監察送一次 |

GUI 自動通知只使用主工作階段，不合併同步封包觀測的輔助記錄。未勾選封存也可通知。載入示例、匯入、重開歷史、套用例外、提前停止或收集失敗均不觸發自動通知。啟用後，側欄和開始監察對話框均有提示。臨時密鑰如需更換，請連網址一併重新輸入。清除設定或關閉視窗即可停用。

```powershell
# 離線預覽示例、檔案或指定的歷史記錄
.\sentineltrace.exe --webhook preview --demo --intel Example-intel.json
.\sentineltrace.exe --webhook preview --scan Example.pcapng
.\sentineltrace.exe --webhook preview --db '@portable' --sessions 1,2
```

CLI 只在 `--webhook test`、`--webhook send` 或明確加入 `--notify` 時使用目前程序的 `SENTINELTRACE_WEBHOOK_URL` 及可選 `SENTINELTRACE_WEBHOOK_SECRET`。避免把含權杖的 URL 或密鑰寫進指令歷史、MCP 設定、分享檔或便攜目錄。只在你信任的終端機和已獲准的接收端使用。以下 PowerShell 7 範例會傳送一項合成測試訊息，結束時恢復舊值。

```powershell
$oldUrl = $env:SENTINELTRACE_WEBHOOK_URL
$oldKey = $env:SENTINELTRACE_WEBHOOK_SECRET
try {
    $env:SENTINELTRACE_WEBHOOK_URL = Read-Host '接收端 URL' -MaskInput
    $env:SENTINELTRACE_WEBHOOK_SECRET = Read-Host '簽署密鑰，留空即不簽署' -MaskInput
    .\sentineltrace.exe --webhook test
} finally {
    $env:SENTINELTRACE_WEBHOOK_URL = $oldUrl
    $env:SENTINELTRACE_WEBHOOK_SECRET = $oldKey
}
```

如要發送統計，在上例的 `try` 內把測試行換成 `.\sentineltrace.exe --webhook send --demo --intel Example-intel.json`。`send` 和 `preview` 支援同一組輸入，CLI 每次會重算。掃描 PCAPNG／PCAP 可用 `--dns-port N`。`--db` 必須另指定 `--sessions`。Windows 基本監察可用 `.\sentineltrace.exe --db '@portable' observe $PID --seconds 10 --notify matches` 或 `--notify always`。觀察結果先存入歷史庫，通知狀態見輸出 `webhook`。即使通知失敗，已完成的封存仍然保留，請勿因此重複收集。獨立的 `test` 或 `send` 失敗會以非零狀態結束。

### 接收端格式及驗證

- 一次 HTTP POST，`Content-Type: application/json`。使用 HTTPS 及 Windows 系統信任驗證。明文 HTTP 僅接受數字形式 `127.0.0.1` 或 `[::1]`。不接受網址內嵌帳戶或 `#` 片段。沒有自動代理設定、重新導向、重試或永久佇列。設定 3 秒連線、5 秒整體請求時限。只將 HTTP 2xx 視為接收端已接受，沒有確認下游處理。逾時不保證接收端未收到。
- [JSON Schema](Webhook.schema.json) 列出全部欄位。`sentineltrace.test` 的 `data` 只有 `synthetic=true`。`sentineltrace.summary` 包括事件及封包數、有效和已抑制告警、有效告警最高分、內置規則次數、情報命中、未知評估及來源受限標記。`intel_applied=false` 表示沒有套用情報包。來源受限或沒有命中不能證明環境安全。
- 摘要不包含原始記錄、網域、IP、PID、檔案路徑、原始封包、檔案雜湊或自訂規則名稱。接收端仍會看到來源網絡資訊、時間及統計。通用 JSON 接收器可直接處理，特定聊天平台若要求專用訊息格式，須由接收端轉換。
- 每次附有 `webhook-id` 及 `webhook-timestamp`（Unix 秒）。設定密鑰後，`webhook-signature` 為 `v1,` 加標準 Base64 簽署。密鑰可用 16 至 256 bytes 的原始 UTF-8，或 `whsec_` 加標準 Base64。建議獨立產生 32 個隨機 bytes，用 `whsec_` 格式交給兩邊。
- 依照 [Standard Webhooks 簽署格式](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md)，接收端以 HMAC-SHA256 驗證 `id.timestamp.` 的 UTF-8 bytes 接上收到的原始 HTTP body，先驗證再解析 JSON。不要重新排版、加換行或重排欄位。用固定時間比較，限制可接受的時間差，例如前後 5 分鐘，並在該時段去重已驗證的 ID。要求簽署的接收端應拒收缺少簽署的請求。

## 重現測試

從原始碼根目錄執行。`.\Build-Portable.ps1 -Offline -Test` 會先編譯和測試，再按明確檔案清單在 Cargo 的目標目錄產生 `SentinelTrace-v1.1.0-portable-win-x64.zip`。它會逐檔比對 SHA-256，拒絕覆寫已有 ZIP。重建的 EXE 可能有不同的連結時間和識別值，請自行計算新雜湊。測試用 Python 3.11+、`mcp`、`jsonschema`、`cryptography` 及 Playwright。ETW 和簽署實測只針對自建測試程序。HTTP 接收器只綁定本機環回，測試使用臨時網址及密鑰，不會傳送到你設定的接收端。

```powershell
.\Build-Release.ps1 -Offline -Test
python -B tests\webhook_lab.py target\release\sentineltrace.exe
python -B tests\mcp_lab.py target\release\sentineltrace.exe --live
python -B tests\desktop_integrations.py target\release\sentineltrace-desktop.exe --live
```

`-Offline` 需要預先備妥 Cargo.lock 的依賴。Linux 支援本機資料讀取、MCP 及摘要預覽的程式碼路徑。桌面、即時監察及 Webhook 網絡傳送目前只提供 Windows 版。
