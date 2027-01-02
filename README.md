# SentinelTrace

SentinelTrace is a Windows investigation tool built with Rust. Follow an alert through process, file, Registry, DNS and network events on one timeline.

SentinelTrace 是用 Rust 編寫的 Windows 調查工具。從一項告警出發，在同一條時間線追查程序、檔案、登錄檔、DNS 和網絡活動。

**v1.1.2 Security Patch · Windows x64 · unsigned portable release / 未簽署便攜修補版** · [Quick start](#quick-start) · [快速入門](#快速入門)

Select **EN** or **繁中** in the toolbar. SentinelTrace remembers your choice. 在工具列切換英文或香港繁體中文，重新開啟時會保留選擇。

## ST-007 · Which PID?

In this synthetic case, two processes share the name `python.exe`. Did the one that wrote `handoff.py` also open the TCP connection? Compare the **PID** column in events **48, 50 and 63**.

兩個程序都叫 `python.exe`。寫入檔案和建立 TCP 連線的是同一個程序嗎？試比較第 **48、50、63** 號事件的 **PID**。

[![English demo of the ST-007 investigation in SentinelTrace · 按圖下載英文示範](Preview/Demo-en.png)][demo]

**[English demo · 英文示範影片 (MP4, 43.5 s)][demo]** · [English captions · 英文字幕 (SRT)][captions] · [Six events · 六項事件](Preview/Events-en.png) · [告警畫面](Preview/Evidence.png)

The video uses the built-in example, with English narration and on-screen captions. Your browser may download the MP4. 影片採用內置示例，附英文旁白及字幕。瀏覽器可能會直接下載影片。

<details>
<summary>Check your answer · 查看答案</summary>

**PID 1000** wrote the file (48). **PID 1001** read it (50) and opened the TCP connection (63). The process name alone would have hidden that distinction.

**PID 1000** 寫入檔案（48）。**PID 1001** 讀取檔案（50），然後建立 TCP 連線（63）。單看程序名稱就會混淆兩者。

Star the repository to revisit this exercise. 想日後再練習，可按 Star 收藏這個專案。

</details>

## Windows download

[v1.1.2 Windows x64 ZIP · 便攜版](https://github.com/adrianckc/SentinelTrace/releases/download/v1.1.2/SentinelTrace-v1.1.2-portable-win-x64.zip) · [SHA-256 checksums · 校驗清單](https://github.com/adrianckc/SentinelTrace/releases/download/v1.1.2/SHA256SUMS-v1.1.2-portable.txt) · [Security patch notes · 修補說明](VERIFICATION.md) · [Windows Cargo SBOM](Notices/windows.cdx.json)

Unsigned binaries · Requires [WebView2][webview] · Starts with synthetic data, no live capture.<br>
執行檔未經數碼簽署，需要 WebView2。啟動時只顯示合成示例，不會開始擷取。

[Screenshots · 功能截圖](#screenshots) · [Codex MCP](#codex-mcp) · [Build · 建置](#開發及驗證)

![SentinelTrace dashboard with 64 demo events, three alerts and two active processes · 示例總覽](Preview/Dashboard-en.png)

[English timeline](Preview/Events-en.png) · [香港繁體中文介面](Preview/Dashboard.png) · HKT (UTC+8)

## Quick start

1. **Download the v1.1.2 Windows x64 ZIP above** and compare its SHA-256 with the checksum supplied with that build. The executables are unsigned. The desktop app needs [Microsoft Edge WebView2 Runtime][webview].
2. **Extract the entire ZIP** into a new writable folder. Keep any previous installation and its Data folder separate. Keep both executables and `SentinelTrace.portable` together. Launch `sentineltrace-desktop.exe` as a standard user. It opens a demo without starting a capture.
3. **Investigate an alert.** Select **EN** and open **Alert Center**. Select **ST-007**, then click **View all 6 evidence items**. Compare the parent’s file write with the child’s read and TCP connection. Click **Back to Alert Center** to return to the alert.
4. **Inspect a packet.** Use **Open** to load `Example.pcapng`. Filter with `udp && dns`, expand the DNS layer and compare the highlighted bytes. This is a separate synthetic capture.

For an authorized live check, choose **Start capture → Processes and Network**, enter a running PID and select a duration. Windows requests elevation for the full timeline and packet capture. Pausing the display keeps collection running. Export or archive the results before closing. To keep a local history, create a SQLCipher vault under **Integrations → Data Protection** with a unique passphrase of at least 12 characters. Save the passphrase in a password manager.

## 快速入門

1. **下載上方 v1.1.2 Windows x64 便攜版**，對照隨附的 SHA-256 校驗清單。兩個執行檔均未經數碼簽署。桌面版需要 [WebView2 Runtime][webview]。
2. **完整解壓**到新的本機資料夾，原有安裝及 Data 目錄請保留在原處。保留兩個執行檔和 `SentinelTrace.portable`，以一般權限開啟 `sentineltrace-desktop.exe`。首次啟動只會顯示示例。
3. **追查告警**　在「告警中心」選取 **ST-007**，按「查看全部 6 項證據」。先看父程序寫入檔案，再追查子程序讀取檔案及建立 TCP 連線的次序。
4. **分析封包**　按「開啟」載入另一份合成示例 `Example.pcapng`，輸入 `udp && dns`，展開 DNS 層，對照右方標示的位元組。

要監察獲授權的程序，選「開始監察 → 程序及網絡」，輸入正在執行的 PID 和時長。完整時間線和封包擷取另需確認 UAC。「暫停畫面」期間仍會收集資料，關閉前請先匯出或封存。

<details>
<summary>Verify the download in PowerShell · 下載後核對雜湊</summary>

Run in the download folder and compare the result with the ZIP entry in the accompanying SHA256SUMS-v1.1.2-portable.txt. 在下載資料夾執行以下指令，核對清單內 ZIP 檔的雜湊值。

```powershell
Get-FileHash .\SentinelTrace-v1.1.2-portable-win-x64.zip -Algorithm SHA256
```

</details>

## Screenshots

### From alert to evidence · 從告警追查證據

The **ST-007** demo scores **35/100**. Each numbered reference opens an event that contributed to the score. Use the MITRE ATT&CK mapping as an investigation lead.

示例的 **ST-007** 對應 **T1059**。按評分依據旁的序號可查看原始事件。分數用於安排覆核次序，不能單憑分數判定入侵。

![ST-007 evidence, risk contributions and event numbers · 告警及評分依據](Preview/Evidence.png)

### Packet inspection · 封包分析

Select a protocol layer to highlight its bytes. The example below shows a 59-byte DNS query over UDP.

選取封包的協定層，查看對應位元組。下圖選取了 IPv4 標頭，右方標示出 20 個位元組。

![DNS query over UDP with IPv4 header highlighted in the hex view · 封包及原始位元組](Preview/Packets.png)

<details>
<summary>Event filters and offline reports · 事件篩選及離線報告</summary>

Filter the timeline with `rule == ST-007` to review the six related events. 在事件檢視器輸入同一條件，即可對照六項證據。

![Timeline filtered to the six ST-007 events · 關聯事件時間線](Preview/Events.png)

Archive sessions in **History**, then export HTML or JSON. 在「歷史調查」選取已封存的工作階段，按「匯出調查報告」。分享前請檢查檔案路徑、網域及位址。

![Offline report covering three example sessions · 跨工作階段調查報告](Preview/Report.png)

</details>

## Codex MCP

SentinelTrace provides seven read-only tools over local stdio. Register the **CLI** from the extracted folder. Registration alone grants no access to private sessions.

SentinelTrace 透過本機 stdio 提供七個唯讀工具。請在解壓後的資料夾開啟 PowerShell，使用 **CLI** 登記。登記後仍須另行授權才可讀取私人工作階段。

### 1. Register once · 首次登記

```powershell
$exe = (Resolve-Path .\sentineltrace.exe).Path
codex mcp add sentineltrace -- $exe --mcp --desktop
codex mcp get sentineltrace
```

**Already registered?** Run only the last command first. If you moved the app, update the existing entry in `~/.codex/config.toml`. The desktop app can generate it under **Integrations → MCP Server → Codex TOML**.

**已登記舊版本？** 先執行最後一行核對路徑。搬移後可用「整合設定 → MCP 伺服器 → Codex TOML」產生新設定，取代原有同名區段。以下路徑只作示例，兩種登記方法選其一。

```toml
[mcp_servers.sentineltrace]
command = 'C:\Tools\SentinelTrace\sentineltrace.exe'
args = ["--mcp", "--desktop"]
```

### 2. Try the demo · 測試示例

Start a new Codex session and try either prompt. 開啟新的 Codex 工作階段，選用以下其中一句。

> Use SentinelTrace with source=demo only. Find alert ST-007 and list its score, MITRE ATT&CK technique and evidence sequence numbers.

> 只用 SentinelTrace 的 source=demo 查詢 ST-007，列出分數、MITRE ATT&CK 技術編號和證據序號。

**Expected result · 預期結果**　35/100 · T1059 · `48, 49, 50, 58, 62, 63`

### 3. Share selected sessions · 限時分享

Use the same portable folder for Codex and the desktop app. Unlock the archive, select **1–20** session IDs in **Integrations → MCP Server** and confirm. Sharing stops after **15 minutes**, when you lock or close the app, or when you click **Stop MCP Sharing**.

請使用同一套便攜版程式。解鎖歷史庫後，在「整合設定 → MCP 伺服器」選擇「桌面限時分享」，核對 **1 至 20 個**工作階段 ID 再確認。分享會在 **15 分鐘**後結束，亦可手動停止、上鎖或關閉視窗。

> **Privacy · 私隱**　Other clients running under the same Windows account may access shared sessions. A client or model service may retain results after sharing stops. 同一 Windows 帳戶下的其他客戶端亦可能讀取分享內容。停止分享不會撤回已交付的資料。 [Integration guide / 整合指南](INTEGRATIONS.md)

## Guides · 使用指南

- [Desktop / 桌面操作](DESKTOP.md) · [Detection rules / 偵測及誤報覆核](DETECTION.md) · [History / 歷史調查](HISTORY.md)
- [File reputation & YARA / 程序信譽](REPUTATION.md) · [IOC & Sigma / 本機威脅情報](INTELLIGENCE.md)
- [SQLCipher & backups / 加密及備份](PROTECTION.md) · [Webhooks / 通知](INTEGRATIONS.md) · [Test results / 測試紀錄](VERIFICATION.md) · [Third-party notices / 第三方聲明](Notices/ThirdParty.txt)

**Platform scope**　Live collection and the desktop app run on Windows. Linux support is limited to offline CLI workflows. Review collection gaps before interpreting a result with zero alerts.

[demo]: https://github.com/adrianckc/SentinelTrace/releases/download/v1.1.1/SentinelTrace-EN.mp4
[captions]: https://github.com/adrianckc/SentinelTrace/releases/download/v1.1.1/SentinelTrace-EN.srt
[webview]: https://developer.microsoft.com/en-us/microsoft-edge/webview2/

---

## v1.1 事件檢視及調查快照

- 修正窄視窗的事件類別、封包協定及後續欄位錯位。選取列保留深色文字，側欄收合時仍可按功能名稱導覽。
- 短視窗優先保留三項待覆核告警。按告警可查看證據和原始事件，再返回原有選取位置。
- 離線 HTML 調查快照提供章節目錄、返回連結、來源限制，以及各工作階段的首末事件間距。事件間距並非連續監察時長。各類遺失或跳過的數字分開呈列。沒有告警也不能排除其他活動。
- 沿用 v1.0 的資料格式。建議解壓到新目錄，既有便攜版與資料保留在原處。新版不會自動移轉舊有資料庫或設定。

## v1.0 加密歷史、設定和便攜版

**完整解壓到可寫入的本機資料夾，保留 `SentinelTrace.portable` 標記。** 桌面版將歷史庫、本機偏好和 WebView2 資料放在程式旁邊的 `Data`。初次開啟只顯示示例，毋須輸入密碼或授予權限。程式不會自動封存。

**第一次保留調查記錄**　先到「整合設定 → 資料保護」建立加密歷史庫，使用至少 12 個字元的獨立密碼。開啟舊版庫時請用「轉為加密副本」，原有明文檔會保留。歷史庫備份和設定備份分開儲存。遺失密碼無法復原。詳見 [資料保護、升級及還原](PROTECTION.md) 和 [操作畫面](Preview/Protection.png)。

| 左方「整合設定」 | 第一次試用 |
| --- | --- |
| 資料保護 | 建立、解鎖、備份或還原 SQLCipher 歷史庫。設定備份可選擇加入本視窗的例外、情報包及 YARA 規則 |
| MCP 伺服器 | 連接 Codex 請選「桌面限時分享」，使用已登記的同一套 EXE。輸入 1 至 20 個工作階段 ID，確認後可唯讀查詢 15 分鐘。示例必須明確指定 `source=demo` |
| Webhook | 按「預覽摘要」先檢查 JSON。通知預設關閉，可選擇手動、命中時或每次監察完成後傳送。網址及可選 HMAC 密鑰只在目前視窗保留 |
| 資料位置 | 核對位置及測試便攜資料夾讀寫。搬移前關閉程式及客戶端。分享軟件請用原裝 ZIP |

[完整連接方式、私隱範圍及搬移指南](INTEGRATIONS.md)　·　[Webhook 預覽](Preview/Webhook.png)　·　[通知格式](Webhook.schema.json)

```powershell
.\sentineltrace.exe --portable
.\sentineltrace.exe --webhook preview --demo --intel Example-intel.json
```

## 本機威脅情報

開啟「威脅情報」→「載入教學示例」，毋須 UAC 或網絡。開場時間線會顯示 **5 次命中，分為 4 組**。按 #58 查看登錄值事件，或到「Sigma 規則」試跑 DNS 規則。開啟 `Example.pcapng` 可見 39 次教學網段命中及 6 次 DNS 請求命中。這些是測試條件，不能據此判定感染。

可匯入本機 JSON 情報包、CSV 指標或單一 YAML 規則，亦可在視窗內建立和驗證。支援即時比對、歷史調查、檔案 SHA-256 比對及附證據報告。修改只在本視窗生效，請按「另存情報包」保留。不會自動下載或上傳情報包。Sigma 限於有收集相應欄位的單一事件規則。

[操作及支援欄位](INTELLIGENCE.md)　·　[威脅情報預覽](Preview/Intelligence.png)　·　[規則編輯器](Preview/Sigma.png)　·　[範例情報包](Example-intel.json)　·　[CSV](Example-ioc.csv)　·　[YAML](Example-sigma.yml)

```powershell
.\sentineltrace.exe --intel Example-intel.json --scan Example.ndjson
.\sentineltrace-desktop.exe --intel Example-intel.json --open Example.pcapng
```

## 程序信譽及行為基線

在「程序信譽」按「選擇程序」或「選擇檔案」，查看 SHA-256、Windows 數碼簽署、YARA 命中及評分原因。先試 [無害測試標記](Example-marker.txt) 和 [自訂規則](Example.yar)。單次檢查不寫入歷史庫。指定程序監察預設檢查根程序的磁碟檔案，可以取消勾選。

建立基線需要至少 3 份經你確認的獨立實機樣本。相同程式版本和模式的下次記錄會比較新活動及 5 秒內的事件突增。詳見 [程序信譽、評分及基線操作](REPUTATION.md) 及 [介面預覽](Preview/Reputation.png)。

```powershell
.\sentineltrace.exe --inspect Example-marker.txt --yara Example.yar
.\sentineltrace.exe --inspect-pid $PID
```

## 第一次使用

1. 初始畫面載入已代換識別資料的實測示例，不會自動監察電腦。按「告警中心」選擇 **ST-007**，再按「查看全部 6 項證據」，查看跨程序、檔案、登錄檔、DNS 和 TCP 的事件次序。
2. 按「開啟」選擇 `Example.pcapng`。這是獨立的合成教學檔。輸入 `udp && dns`，點選「DNS」協定層，對照右方原始位元組。按「追蹤對話」查看同一對端點。
3. 按「開始監察」選擇「程序及網絡」，輸入正在執行的 PID，選擇時間後開始。「完整時間線」與「封包擷取」會另行要求 Windows UAC 確認。只有收集器需要提升權限。
4. 「暫停畫面」期間繼續收集。完成後按「匯出」另存新檔。未儲存的資料會在關窗後捨棄。需要跨次調查，可勾選「本次完成後存入本機歷史庫」，或到「歷史調查」按「存入目前記錄」。
5. 在「歷史調查」搜尋記錄，選取工作階段，按「跨階段關聯」查閱重複線索，或按「匯出調查報告」建立離線 HTML 或 JSON。

**私隱提示**　新安裝預設使用加密歷史庫。舊版明文庫、明確指定的普通 SQLite 檔、另存的事件、封包及調查報告要獨立保管。詳見 [歷史庫、封包配對及報告指南](HISTORY.md) 和 [示例調查報告](Example-report.html)。

[桌面版操作、篩選語法及限制](DESKTOP.md)　·　[偵測與誤報覆核](DETECTION.md)　·　[實機驗證](VERIFICATION.md)　·　[第三方聲明](Notices/ThirdParty.txt)

## 命令列及離線檢視器

`sentineltrace.exe` 保留原有命令列功能，預設使用程序及端點快照。Windows x64 可選擇程序樹、檔案、登錄檔、網絡及 DNS 監察，或在指定 IPv4 介面限時擷取封包。獨立的 [Timeline.html](Timeline.html) 可在瀏覽器查閱時間線及既有告警。桌面版會重新分析載入的完整時間線。命令列可離線重播 Windows 時間線及分析 PCAPNG／PCAP。

## 威脅偵測與命令列重播

**先試離線示例。** 解壓縮後開啟 [Timeline.html](Timeline.html)。內置 64 項經過處理的 Windows 實測事件及 3 個告警。選擇 35 分的 ST-007，按「查看全部 6 項證據」，可以沿時間線核對父程序寫入、子程序啟動及讀取、登錄檔、DNS 和 TCP 連線。這次測試只讀取一個文字標記檔，沒有執行該檔案。

| 要做的工作 | 方法 | 權限 |
| --- | --- | --- |
| 查看七條規則及 ATT&CK 對照 | `.\sentineltrace.exe --rules` | 一般 |
| 只看示例告警及統計 | `.\sentineltrace.exe --analyze Example.ndjson` | 一般 |
| 重播現有 v0.3 至 v1.1 時間線，產生新報告 | `.\sentineltrace.exe --analyze activity.jsonl --out report.jsonl` | 一般 |
| 即時偵測並保留證據 | 以下 `--timeline --detect` 指令 | 本機要求管理員 |

```powershell
# 在管理員 PowerShell 先確認要監察的程序已經啟動
$targetPid = Read-Host 'Target PID'
.\sentineltrace.exe --timeline --detect --pid $targetPid --seconds 30 --out activity.jsonl
```

結束後在 **Timeline.html** 按「開啟 JSONL」，選擇 `activity.jsonl`。按分數細項可只查看該項證據。按「返回告警」回到原有程序篩選。待覆核告警排在已抑制告警之前，同組內按分數由高至低排列。分數用於安排調查次序，不能解讀成惡意機率。檢視器只讀取本機資料。按 MITRE 連結才會前往外部網站。

確認誤報後可展開「建立誤報例外」，填寫原因及期限，下載單一例外 JSON。在下次重播或即時偵測加上 `--exceptions` 才會生效。例外按規則、程序檔名、完整目標、分數上限及到期時間配對。命中的告警及原始事件仍保留。套用例外前請先核對檔案來源，程序檔名可以相同。

```powershell
# 將下載的例外檔放在目前目錄，以下以 ST-003 為例
.\sentineltrace.exe --analyze activity.jsonl --exceptions review-ST-003.json --out reviewed.jsonl
```

`--out` 只建立新檔，重試時請另選名稱。`--json` 將完整時間線連同告警及統計輸出至 stdout。兩者都省略時，偵測模式只顯示告警摘要和統計。`--timeline --detect --out` 會同時在 stderr 提示待覆核告警。`--detect` 需配合 `--timeline`，不會在一般快照或封包回放中自動啟動。現有的 PCAPNG 不包含這套規則所需的程序生命週期及主機活動。

詳見 [規則、分數及例外格式](DETECTION.md) 與 [實機驗證及限制](VERIFICATION.md)。

## 程序樹及統一時間線

如需只錄製事件，省略 `--detect`。在已解壓的資料夾開啟管理員 PowerShell。先用 --tree 找出要觀察的程序。以下時間線範例會追蹤你輸入的程序及其後代 30 秒。請在監察開始前啟動目標程式。

```powershell
# 一般權限可用，列出目前程序樹或指定分支
.\sentineltrace.exe --tree
.\sentineltrace.exe --tree --pid $PID --json

# 在管理員視窗輸入已經執行中的目標 PID
$targetPid = Read-Host 'Target PID'
.\sentineltrace.exe --timeline --pid $targetPid --seconds 30 --out activity.jsonl
```

打開 Timeline.html，按「開啟 JSONL」選擇 activity.jsonl。頁面只在本機讀取單一檔案，上限 32 MiB。可按程序識別值、類別、PID、機碼、路徑、IP 或域名篩選。按事件列可查看原始欄位。時間以香港時間顯示，按事件時間及輸出序號排列。未完成的記錄會顯示警告。示例已代換 PID、程序識別值、路徑、機碼、端點、時間及序號。

- `--timeline --pid N` 追蹤指定程序、啟動時可確認的子樹及之後由 ETW 識別的後代。即使根程序結束，也可以繼續記錄已追蹤的子程序。省略 --seconds 時以 Ctrl+C 結束。--seconds 範圍為 1 至 300。輸出檔名必須未被使用。
- `--timeline --pid N --json` 將 JSON Lines 寫入標準輸出。省略 --json 及 --out 時顯示 UTC 文字。--out 一律寫入 JSONL。不要將時間線模式與 --etw、--once、--capture 或 --read 混合使用。
- `--timeline --all` 監察整個系統內可識別的程序，排除監察程式本身。只應在獲授權的電腦使用。大量檔案及登錄檔活動會增加系統負荷、檔案大小和敏感資料風險，建議優先使用 --pid。
- 完整時間線要求 Windows 容許啟用五個 ETW 來源。本機需要管理員權限。--pid 在本機 ETW 消費端篩選，並非限制 Windows 只產生指定程序的事件。命令列程式不會自行提升權限。沒有管理員權限仍可使用 --tree 和本機已允許的 --etw 模式。

### 五類事件的關係

每項事件包含 event_unix_us、sequence、category、event、pid 和 actor。actor.birth 用來分辨同一個 PID 的不同生命週期。actor.parent_pid 及 actor.parent_birth 連接父程序，depth 是分支深度。初始快照只連接身份可比較、比子程序更早建立的父程序。ETW 有提供父程序序號時會再核對。未知或不符的關係不會猜配。

| 類別 | 內容及限制 |
| --- | --- |
| process | process_present 為初始快照，process_start 及 process_exit 為之後的 ETW 事件。沒有收集命令列 |
| file | 開啟、建立、讀寫、改名及刪除。bytes 是要求的 I/O 大小，並非一定完成的大小。_request 是操作要求，不能單憑要求判斷成功 |
| registry | 開啟、建立、刪除機碼及查詢、設定、刪除值。status 為原始 Windows NTSTATUS，0 代表成功。記錄值名稱，不輸出值的內容 |
| network | TCP 連接、接受、斷線及 UDP 收發。local 和 remote 為端點，沒有封包內容 |
| dns | DNS Client 查詢及結果，保留查詢名稱、類型及回傳狀態。並非所有加密 DNS 都會經過此來源 |

File 路徑可為 Windows NT 裝置路徑。Registry 的 key_source 可能為 event、relative、base_object、key_object 或 unresolved。物件配對引用同一程序先前的開啟事件，路徑有機會只包含相對部分。沒有觀察到開啟、物件關閉或快取到達上限時，可能無法顯示完整路徑。工具不輸出核心指標。路徑、域名及機碼名稱仍屬敏感資料，分享前請遮蓋。

時間線在輸出前保留約 1.25 秒排序時間，記憶體佇列滿時會提前輸出。late 表示該事件時間早於已輸出的記錄。timeline_stats 顯示事件數量、遲到數量、ETW 事件及緩衝區損失、程式佇列丟棄數。遲到事件可按時間重新排列。數量為零不代表來源完整。未支援的事件版本、無法識別程序或啟動期間的競態可能導致遺漏。請以 Ctrl+C 或 --seconds 結束。

## 原有快照及網絡監察

在 sentineltrace.exe 所在的資料夾開啟 PowerShell，選用以下指令。按 Ctrl+C 停止。

```powershell
# 建議使用。以 ETW 補充快照之間的短連線
.\sentineltrace.exe --etw --changes-only

# 只追蹤一個 PID，輸出 JSON Lines
.\sentineltrace.exe --etw --pid $PID --changes-only --json

# 先顯示統計，再持續列出新變化
.\sentineltrace.exe --changes-only

# 查看目前所有程序及網絡端點一次
.\sentineltrace.exe --once

# 觀察 Chrome 的現有端點及後續變化
.\sentineltrace.exe --name chrome.exe

# 只查看目前 PowerShell 的 PID
.\sentineltrace.exe --pid $PID --once

# 每 100 毫秒取樣，共 101 次，輸出 JSON Lines
.\sentineltrace.exe --json --changes-only --interval-ms 100 --samples 101
```

省略參數時先列出所有現有程序及端點，再持續列出變化。預設週期為 250 毫秒，可選 50 至 60000 毫秒。取樣及輸出所需時間受系統負載影響。標準輸出用於事件，標準錯誤輸出用於提示及錯誤。輸出可能包含私人程序名和 IP 地址，分享前請先遮蓋。

## ETW 即時事件

加上 `--etw` 會同時使用 Microsoft-Windows-TCPIP 及 Microsoft-Windows-DNS-Client。需要 Windows 容許帳戶建立即時追蹤並啟用兩個來源。本機使用 Performance Log Users 權限通過測試。啟用失敗會明確報錯。按 Ctrl+C 或使用 `--samples` 正常停止，讓工具沖清緩衝及結束工作階段。請避免強制終止或直接關閉視窗，否則可能遺留 ETW 工作階段。

| JSON event | 可核對資料 |
| --- | --- |
| etw_tcp_connect / etw_tcp_accept / etw_tcp_disconnect | PID、本機端點、對端、系統狀態碼 |
| etw_udp_send / etw_udp_receive | PID、兩端地址及該事件的位元組數 |
| etw_dns_query / etw_dns_result | 事件來源 PID、查詢名、類型及 Windows 回傳狀態 |
| etw_stats | 結束時的 ETW 事件損失、緩衝區損失及應用程式佇列丟棄數 |

event_unix_us 是事件發生時間，單位為 Unix 微秒。ETW 可能延遲送達，同一連線亦可能出現在快照內。兩者不應直接相加。只解讀已支援的事件版本，統計為零亦不能證明沒有遺漏。process_start_key 由 TCPIP 事件提供，可能為空，不能直接等同快照的 birth。DNS Client 事件可能來自快取或代理程序，未必有對應的網絡封包。Windows status 亦不等同 DNS 封包的 rcode。

ETW 支援 `--pid`，不接受 `--name` 或 `--once`。短命程序離開後無法單憑 PID 確認名稱。程序建立及結束仍然靠快照觀察。

## 封包擷取及分析

在管理員 PowerShell 查閱本機 IPv4 地址，選定獲授權的網絡介面。以下範例會提示輸入地址，只儲存涉及端口 53 的封包。請使用未存在的輸出檔名。如毋須儲存，省略 `--out`。

```powershell
Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,IPAddress
$ip = Read-Host 'Local interface IPv4'
.\sentineltrace.exe --capture $ip --seconds 10 --port 53 --out dns.pcapng

# 以下離線分析毋須管理員權限
.\sentineltrace.exe --read dns.pcapng --json
.\sentineltrace.exe --read dns.pcapng --port 53 --out selected.pcapng
```

- Windows 原生擷取使用 [SIO_RCVALL](https://learn.microsoft.com/en-us/windows/win32/winsock/sio-rcvall) 的 RCVALL_IPLEVEL，限指定介面的 IPv4，沒有乙太網絡標頭。接收時間為本機讀取時刻。預設 10 秒，可選 1 至 300 秒。環回、VPN、虛擬介面及網卡卸載可能影響可見範圍。
- `--peer IP` 及 `--port N` 可同時使用，匹配來源或目的地。篩選在程式收到封包後、顯示及寫檔前執行。有篩選時會略過無法解析的封包。沒有符合條件的封包時不會建立輸出檔。PCAPNG 可能包括完整私人內容，請限制存取並留意硬碟容量。
- `--read -` 從二進制標準輸入讀取。支援 little-endian PCAP 2.4 及 PCAPNG 1.x Enhanced Packet Block，單一區塊上限 4 MiB。可讀 IPv4／IPv6、Ethernet 及 Raw IP。重寫時保留所選封包和微秒時間，按鏈路類型合併介面，不保留原有選項、註解或介面名稱。
- TCP 顯示旗標、端點及 payload 長度。DNS 預設識別 53 及 5353，可用 `--dns-port N` 加入測試端口。僅解讀同一封包內完整的首個問題、回應碼及答案數量，未做 IP 分片、TCP 串流重組或加密 DNS 解密。
- 桌面版可勾選「同步觀察指定 PID」，收集完成後以同機網絡事件自動比對封包。CLI 可用 `--db` 匯入同次開機的時間線及封包，明確指定相同 `--host` 標籤。候選 PID 及證據保留在歷史庫，PCAPNG 內的原始封包維持不變。packet_stats 是已接收的統計，無法反映核心層可能丟失的封包。

## 閱讀命令列快照

| 畫面 | JSON event | 意義 |
| --- | --- | --- |
| BASELINE | baseline | 套用篩選後的首次統計，unresolved 包括已失效的連線 |
| PROC = / NET = | process_present / socket_present | 開始監察時已存在 |
| PROC + / NET + | process_seen / socket_seen | 今次首次觀察到 |
| NET ~ | socket_changed | TCP 狀態或相同端點的數量改變 |
| NET - / PROC - | socket_gone / process_gone | 上次存在，今次已觀察不到 |

時間以 UTC 顯示，香港時間為 UTC+8。JSON 的 observed_unix_ms 為取樣完成時的 Unix 毫秒時間，sample 從 1 開始。所有事件都是觀察結果。同一批次內的輸出次序不能證明實際發生次序。parent_pid 只記錄父程序編號，未驗證該父程序仍然存在。

TCP 顯示本機及對端地址，<-> 不代表由哪一方發起。LISTEN 及 UDP BOUND 只有本機地址。UDP 端點不代表已傳送資料。相同 PID、程序識別值、協議及地址組合會合併，count 是相同項目的數量。沒有封包或流量統計。

| owner_status | 判斷依據 |
| --- | --- |
| matched | 讀取網絡表前後，PID、程序識別值及程序資料一致 |
| inactive | TIME_WAIT 或 CLOSED，不指派給現存程序 |
| no_pid | 系統沒有提供非零 PID |
| process_missing | 讀取程序表時找不到該 PID |
| birth_unknown | 無法取得程序識別值 |
| identity_unconfirmed | 前後資料不一致或程序已消失 |

未能配對時 owner 為 null。狀態不代表威脅等級。--name 只顯示名稱完全符合的程序及已核對的端點，英文字母忽略大小寫。--pid 也顯示指定 PID 下未能配對的端點。兩個條件可同時使用。PID 可以重用，請同時比較 birth。此欄位只用於本機同一次開機期間的比較。

## 已知限制

- 預設快照仍可能遺漏取樣之間的活動，可加上 --etw 補充網絡事件。程序表及四張網絡表並非同一時刻的原子快照。識別值或存取權改變亦可能造成移除後重新出現的記錄。
- 系統拒絕讀取整張表時會報錯並退出，避免產生大量虛假的移除事件。請在一般 Windows 終端機執行。受限沙盒可能回傳 os error 5。
- v1.1 的七條事件關聯規則只覆蓋指定行為，沒有自動封鎖、隔離或 Linux 即時收集器。告警需要人工覆核。未出現告警不等於沒有風險。

## 開發及驗證

原始碼使用 Rust 2024 及 Cargo.lock。工作區需要 Rust 1.92 或以上。Windows x64 請使用 MSVC、Windows SDK、nmake 和原生 Windows Perl，例如 [Strawberry Perl](https://strawberryperl.com/)。設定好 PATH 或 `OPENSSL_SRC_PERL`。Windows 內置 SQLCipher 4.22.0、SQLite 3.55.0 及 OpenSSL 4.1.1 的 libcrypto。Cargo.lock 鎖定 [rusqlite 上游修訂](https://github.com/rusqlite/rusqlite/commit/6a9db9f389d7c11d84c7116ff98d16e59753e56c) 及 sqlcipher-src。首次建置需下載依賴，已有完整快取才可使用 `-Offline`。發行版請從空白 target 以 `Build-Release.ps1` 建置，靜態連結 C Runtime，移除編譯主機路徑並逐一檢查兩個 EXE。Linux CLI 需系統 SQLite 開發檔案及 `pkg-config`，建議 SQLite 3.38 或以上並啟用 JSON 函數。Linux 尚未提供桌面版、SQLCipher 及即時收集器。整合測試使用 Python 3.11 或以上，並須允許本機 IPv4 及 IPv6 loopback。

```powershell
cargo fmt --all -- --check
.\Build-Release.ps1 -Test
cargo clippy --workspace --locked --all-targets -- -D warnings
python -B tests\protection.py target\release\sentineltrace.exe --live
python -B tests\desktop_protection.py target\release\sentineltrace-desktop.exe
# 產生只含發行檔案的 Windows x64 ZIP，已存在同名 ZIP 時不會覆寫
.\Build-Portable.ps1 -Offline
python -B -S tests\replay.py target\release\sentineltrace.exe --limits
python -B tests\intelligence.py target\release\sentineltrace.exe --live
python -B tests\desktop_intelligence.py target\release\sentineltrace-desktop.exe --live
python -B tests\reputation_windows.py target\release\sentineltrace.exe
python -B tests\desktop_reputation.py target\release\sentineltrace-desktop.exe
python tests\live_windows.py
python tests\short_windows.py target\release\sentineltrace.exe
```

MCP、Webhook 和搬移驗收見 [整合指南](INTEGRATIONS.md)。桌面版測試、所需 Python 套件及實測範圍見 [DESKTOP.md](DESKTOP.md)。`tests/replay.py` 只處理合成記錄。`--limits` 另測試程序和記憶體內事件數上限。一般權限的程序、網絡及情報測試不需要 UAC。以下完整時間線實測需要自行審閱編譯檔及確認 UAC。請從一般權限 PowerShell 執行以下受控測試，只有監察程式提升權限。

```powershell
.\tests\run-detection.ps1 -ExpectedHash (Get-FileHash target\release\sentineltrace.exe).Hash -WithException
# 測試回傳 target\v04-... 目錄，輸入該次實際目錄名稱
$lab = Read-Host 'Test directory'
python -B tests\viewer_detection.py "$lab\timeline.jsonl" target\release\sentineltrace.exe Timeline.html
```

測試只操作自建臨時檔案、HKCU 測試機碼及本機環回連線，完成後清理這些資料檔和機碼。`-WithException` 會在本機磁碟的新測試目錄建立有效 15 分鐘、只供該次測試的 55 分例外。省略此選項可測試沒有例外時的結果。實測 JSONL、程序樹、例外及測試狀態留在 `target` 的獨立目錄，請勿直接分享。瀏覽器驗證需安裝 Python Playwright 及 Chrome。

如需重做 v0.3 受控測試，可在本機專案根目錄執行 `./tests/run-timeline.ps1 -ExpectedHash (Get-FileHash target/release/sentineltrace.exe).Hash`。此測試要求使用者確認 UAC，建立臨時的 HKCU 測試機碼及檔案，完成後移除測試機碼及臨時資料檔。驗證用 JSONL、程序樹、測試狀態及標記保留在 target 下獨立目錄。tests/viewer.py 使用 Python Playwright 與 Chrome，參數為該目錄的 timeline.jsonl。

以下設定只適用於自行將 Rust 工具鏈及依賴快取放在 `.local` 的開發環境。GitHub 原始碼及便攜版均不附帶這個目錄。使用標準 Cargo 安裝的開發者可略過。

```powershell
$env:Path = "$PWD\.local\toolchain\bin;$env:Path"
$env:CARGO_HOME = "$PWD\.local\cargo-home"
```

src/model.rs 定義 Collector、Snapshot、Process 與 Endpoint。src/engine.rs 比較快照，保留已消失端點原有的程序身份。src/windows/ 僅在 Windows 編譯。日後可在 src/linux/ 實作 Collector，提供程序識別值與端點資料，再接入 src/main.rs 的 monitor。`src/source.rs` 和 `src/store.rs` 共用檔案驗證及工作階段緩衝。`src/history/` 處理 SQLite、搜尋、關聯、配對及調查報告。`src/intel/` 處理本機情報包、欄位、規則及即時比對。`src/detection/` 透過共用事件欄位執行規則，可獨立重播 Windows 時間線。現時非 Windows 平台的即時監察回傳 Unsupported。

Windows 優先使用 [SystemBasicProcessInformation](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation) 的 SequenceNumber。啟動時如無法使用，改用 ToolHelp 及 [GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)。網絡資料源為 [GetExtendedTcpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable) 及 [GetExtendedUdpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedudptable)。
