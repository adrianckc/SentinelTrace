# SentinelTrace Desktop v1.1.1

## Language / 介面語言

Extract the entire unsigned ZIP into a new, writable Windows x64 folder. Run `sentineltrace-desktop.exe` as a standard user with WebView2 installed. The first launch uses the Windows display language, with Traditional Chinese for Hong Kong, Macao or Taiwan and English otherwise. Change it with **EN / 繁中** in the toolbar. The desktop remembers your selection. The adjacent button toggles the dark theme.

Open **Alert Center → ST-007 → View all 6 evidence items**. Switch languages while viewing event 63 to see the same demo selection. The switch reloads the interface. Finish any current work and save captures first. Temporary filters, marks and form edits may reset. Paths, captured data, raw JSON, user notes and system messages stay in their original language. Timestamps use HKT.

桌面版首次啟動時會按 Windows 顯示語言選擇介面。可在工具列選擇 **EN / 繁中**，旁邊的按鈕可切換深色模式。切換語言會重新載入介面，請先完成手上的工作並儲存記錄。示例可保留選取的告警和證據，暫時篩選、標記和表單輸入則可能重設。原始記錄、檔案路徑及使用者備註維持原文。

- **Offline viewer** · Open `Timeline.html` in a browser and use its own language selector.
- **Reports** · Desktop HTML reports follow the selected language. For CLI HTML reports, pass `--language en` or `--language zh-HK`.
- **CLI help** · Run `sentineltrace.exe --help` or `sentineltrace.exe --help-zh-HK`. Add `--db` before the help flag for archive commands.

## Windows 桌面版

Windows x64 本機監察及調查工具。桌面視窗由 Rust、Tao 及 Wry 建立，介面檔案內嵌在 EXE，使用已安裝的 [Microsoft Edge WebView2 Runtime](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution)。開啟應用程式毋須啟動本機 Web Server。沒有帳戶或常駐服務。Webhook 及本機 MCP 均需明確設定。

## 便攜版及整合設定

使用包含 `SentinelTrace.portable` 的發行包，資料目錄是程式旁邊的 `Data`。在「整合設定 → 資料位置」可按「檢查便攜版」。在「資料保護」選擇啟動時使用示例或空白頁，按「儲存偏好」才會保留。備份設定和備份歷史必須分別執行。[資料保護指南](PROTECTION.md) 說明轉換、上鎖、搬移及還原。[整合指南](INTEGRATIONS.md) 說明 Codex 限時唯讀分享和 Webhook。

## 快速開始

解壓縮整個 Windows 套件。在檔案總管以一般權限開啟 **`sentineltrace-desktop.exe`**。應用程式起始畫面顯示「實測示例」。只有按「開始監察」並在對話框確認後才會收集資料。兩個 EXE 均未簽署，請核對來源和版本雜湊。

- **比對威脅情報**　在「威脅情報」按「載入教學示例」或載入自己的 JSON、CSV、YAML。按命中證據跳到事件或封包。規則編輯器支援範本及試跑。修改只套用至本視窗，需要保留時請另存情報包。詳見 [情報及 Sigma 指南](INTELLIGENCE.md)。
- **檢查程序**　「程序信譽」支援單次檢查、監察後比較、搜尋已存分析及管理基線樣本。選擇程序後按 PID 和建立識別值核對。選擇檔案和自訂 YARA 規則只使用 Windows 檔案對話框。詳見 [程序信譽指南](REPUTATION.md)。
- **跟進告警**　在「告警中心」點選 35 分的 ST-007，檢視每項加分理由。按「查看全部 6 項證據」可同時看到父程序寫入、子程序啟動及讀取、設定登錄值、DNS 查詢及 TCP 連線。按「返回告警中心」回到同一項告警。
- **查看封包**　按「開啟」選擇 `Example.pcapng`，輸入 `dns && udp`。點選 UDP 或 DNS 層查看相應位元組。選擇「追蹤對話」可查看該對端點的雙向記錄。這份教學檔由 `tests/demo_packets.py` 離線生成，內容使用固定示例位址及 `sentinel.test`，不會發出網絡要求。
- **監察自己的程序**　先開啟目標程式。按「開始監察」，選擇模式、程序或介面及 1 至 300 秒的時限，再按「開始」。先用 15 至 30 秒短錄確認範圍。收集結束後按「匯出」保留資料。
- **重開調查**　先建立或解鎖加密歷史庫，再到「歷史調查」手動存入記錄，跨工作階段搜尋及匯出報告。舊版普通 SQLite 仍可讀寫，轉換前的檔案和匯出檔均未加密。詳見 [歷史庫指南](HISTORY.md)。

隨附的 [總覽](Preview/Dashboard.png)、[事件](Preview/Events.png)、[告警證據](Preview/Evidence.png) 和 [封包分析](Preview/Packets.png) 預覽均取自桌面程式。前三張使用經處理的示例時間線，最後一張使用合成封包。

## 收集模式與權限

| 模式 | 資料及範圍 | 權限及限制 |
| --- | --- | --- |
| 程序及網絡 | 每 400 ms 比較程序及 TCP／UDP 端點，配合 TCPIP、DNS Client ETW。預設單一 PID，可明確選擇全部程序 | 一般權限起動。若系統拒絕網絡 ETW，畫面會標示只有快照。單一 PID 的程序退出或身份改變時停止 |
| 完整時間線 | 指定 PID 及已核實的子樹，收集 Process、File、Registry、Network、DNS。七條規則在一般權限程序執行 | Windows UAC。啟動時及提權後核對根程序身份。標準排序等候約 1.25 秒，另有事件來源的傳送延遲 |
| 封包擷取 | 指定一個本機 IPv4 介面，可另加單一端口及對端 IPv4。可指定額外 DNS 端口 | Windows UAC。使用 [SIO_RCVALL](https://learn.microsoft.com/en-us/windows/win32/winsock/sio-rcvall) 的 IP 層擷取。未提供核心丟包數，VPN、環回、卸載及虛擬介面可影響可見範圍 |

請只監察獲授權的裝置及流量。核心 ETW 在 Windows 端可能產生範圍外的事件，收集器在輸出前按程序樹篩選。封包篩選在收到封包後、傳往 GUI 前進行，端口及對端條件可分別匹配來源或目的地。設定條件時，無法解碼的封包會略過。未設條件會保留介面收到的原始資料，可能包含敏感內容。

指定程序及完整時間線預設在開始收集前檢查根程序的磁碟檔案。可以取消該選項。檢查失敗會顯示警告。收集完成後，可在程序樹選取根程序，按「程序信譽」查看結果。「告警中心」的行為提示與七條事件規則分開顯示。監察與檢查使用一般權限，完整時間線的核心事件由獨立提升權限的收集器提供。匯出原始時間線不包含檔案分析，需保留分析時請選擇封存及匯出調查報告。

一個視窗同時處理一次監察。封包擷取可另外勾選「同步觀察指定 PID」，選擇已在執行的程序。以一般權限同步收集該程序及符合介面、對端和端口的網絡 ETW 事件，收集完成後建立單一候選、有歧義及未配對三類結果。PID 選項只限制網絡觀察，原始封包仍按介面、對端及端口篩選。建議限制對端及端口。候選程式需要覆核，PCAPNG 本身不會新增 PID。

「暫停畫面」期間仍會收集並計算時限。「停止」會通知收集器結束並處理剩餘事件。關窗亦會停止收集。若已勾選封存，請先等候寫入完成，確認歷史庫內有該次記錄。沒有另存或封存的資料會捨棄。更換工作階段時如有未匯出的即時記錄或標記，會先提示。書籤只供本次畫面使用，不會寫入匯出檔案。

## 工作區

| 位置 | 可進行的操作 |
| --- | --- |
| 總覽 | 查看總數、已識別程序、網絡及 DNS 事件、最高待覆核分數與程序排名。時間圖的兩條虛線表示已縮短的空檔，圖下注明長度。點長條或分佈圖可查看相應記錄 |
| 事件檢視器 | 點欄名排序、按類別縮小範圍、右鍵加入條件、標記事件。下方顯示欄位及原始 JSON。拖曳中間分隔線改變高度，雙擊重設 |
| 封包分析 | 查看 Frame、IP、TCP／UDP、DNS、HEX 及 ASCII。每頁 1,024 bytes。只有成功驗證位移的層才會在 HEX 標示範圍。雙向對話依協定及端點分組，重用相同端點的連線可能合併 |
| 程序樹 | 以 PID 及同次開機的 `birth` 區分實例，父子邊需要核對 `parent_birth`。缺少身份的活動仍可在事件表查看。單獨的 ETW 網絡 PID 觀察不會當作已確認擁有者 |
| 告警中心 | 先顯示待覆核告警，同組按風險分數由高至低排列。按規則、程序、ATT&CK、目標、分數等級或狀態搜尋，查看觸發條件、可能的正常用途、建議覆核項目及所引用的事件 |
| 偵測規則及誤報例外 | 查閱七條規則及 MITRE ATT&CK 對照。例外按規則、檔名、目標、分數上限及限期配對，只改變覆核狀態。詳見 [偵測指南](DETECTION.md) |
| 程序信譽 | 檢查檔案、程序身份、數碼簽署及 YARA，管理經人手確認的行為樣本，對照 SHA-256 指標 |
| 威脅情報 | 比對本次或所選歷史記錄、回查證據、維護 IOC 及編輯 Sigma。監察期間會逐批更新，未完成的結果屬暫時資料 |
| 歷史調查 | 查閱已封存工作階段，按時間及結構化欄位搜尋，從重複線索定位記錄，核對記錄完整性及匯出所選範圍 |

按左下方狀態列可查看 `timeline_stats`、`detection_stats` 或快照統計。`events_lost`、`buffers_lost`、`queue_dropped` 分別反映來源報失及程式佇列狀態。`coverage_limited` 提示有事件未能納入分析。沒有告警不能證明安全，請先看覆蓋情況。

## 顯示篩選

可輸入關鍵字或使用下列 SentinelTrace 語法。按「條件」以表單建立，按問號套用例子。無效語法會顯示錯誤並保留上次有效結果。篩選只改變顯示內容，完整收集及偵測會繼續。

| 想找的資料 | 篩選式 |
| --- | --- |
| 指定子程序的 DNS 或 TCP | `pid == 1001 && (dns or tcp)` |
| 指定程序實例 | `pid == 1001 && birth == "seq:102"` |
| 檔案改名要求 | `file && event == file_rename_request` |
| 登錄值及機碼名稱 | `registry && value == TestLabel && key contains "Software"` |
| 任一端點使用 53 的 UDP | `udp.port == 53` |
| 有單一程序候選的封包 | `pairing == matched && pid == 3200` |
| DNS 首個 AAAA 問題 | `dns && dns.type == AAAA` |
| Web 端口流量 | `tcp && (port == 80 or port == 443)` |
| ST-003 高分證據 | `rule == ST-003 && score >= 70` |
| 未受例外抑制的關聯事件 | `disposition == active` |
| 標記、遲到或狀態碼非零 | `marked or late or failed` |

支援 `==`、`!=`、`contains`、`starts_with`、`ends_with`，數字支援 `>`、`>=`、`<`、`<=`。可用 `!`、`&&`、`||`、括號組合，也接受 `not`、`and`、`or`。文字比較忽略大小寫，含空格的值請加引號。缺少欄位時比較不成立。`ip.addr`、`port` 等多值欄位的 `!=` 要求所有已知值都不相等。事件表的 `score` 取其關聯告警的最高分，包括已抑制項目。規則及狀態會分別比對所有關聯項目，要核實同一條告警的條件請回到告警中心。

| 快捷鍵 | 操作 |
| --- | --- |
| Ctrl + O ／ Ctrl + S | 開啟記錄 ／ 另存完整記錄 |
| Ctrl + F | 搜尋目前清單 |
| ↑、↓、Home、End、Page Up、Page Down | 在記錄列表移動 |
| 空白鍵 | 切換所選記錄的標記 |

## 重播、證據及例外

```powershell
.\sentineltrace-desktop.exe --open Example.ndjson
.\sentineltrace-desktop.exe --open Example.pcapng
.\sentineltrace-desktop.exe --open activity.jsonl --exceptions review.json
.\sentineltrace-desktop.exe --open lab.pcapng --dns-port 53000
```

- **完整時間線**　讀取 v0.3 至 v1.0 的完整 JSONL 或 NDJSON，忽略檔內既有告警和偵測統計，以目前規則及已載入例外重新計算。要保留原先決定，請保存原始檔案。首次讀取已套用例外的時間線而沒有提供同一例外檔，覆核狀態可與原檔不同。
- **程序及網絡**　桌面版快照封存由 `basic_start` 起始，包含按序號排列的事件及 `basic_stats`。此模式保留快照和 PID 觀察，不計算完整時間線規則。命令列舊式快照輸出不屬於此格式。
- **封包**　可載入受支援的 little-endian PCAP 或 PCAPNG。預設解碼 53 及 5353，另可在「使用說明」選擇「指定 DNS 端口開啟封包」。未支援 IP 分片重組、TCP 串流重組或加密 DNS 解密。完整或篩選匯出均寫為 PCAPNG，按原始次序保留封包及微秒時間。重新編碼不保證保留註解、介面名稱、來源檔格式或其他選項。
- **證據**　「匯出證據」輸出 `sentineltrace.evidence.v1` JSON，包含單一告警、去重後的證據、程序身份事件及當時已有的統計。收集未完成時 `complete` 為 false。證據檔供閱讀及覆核，重播請使用完整時間線。
- **誤報覆核**　完成收集後，從待覆核告警建立獨立例外 JSON。原因限單行 512 UTF-8 bytes，期限可選 1、7 或 30 日。另存後還須按「誤報例外」載入才會生效。更換或移除例外會重新分析已完成的時間線，並重設篩選及標記。例外不會自動載入下一個視窗。
- **限制**　只會建立新檔。開啟檔案上限 128 MiB，JSON 單行最多 1 MiB，例外檔最多 1 MiB。工作階段最多 50,000 行記錄或 64 MiB 記錄資料，以先達者為準。行數包括起始、告警和統計。記錄資料量包含序列化欄位及原始封包，不代表程式總記憶體。達上限會停止並提示資料不完整，部分 JSONL 可能欠缺結尾統計，無法作完整重播。

## 架構及私隱

`desktop/src` 處理原生視窗、檔案對話框、收集、歷史庫背景工作及通訊。事件讀取、驗證、緩衝及 SQLite 核心與 CLI 共用。`desktop/ui` 使用本機 HTML、CSS 及 JavaScript。依照 [WebView2 安全建議](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/security)，介面只使用內置來源，限制導覽、新視窗及下載，以純文字顯示匯入資料。命令以 Rust 型別解析，介面只可透過系統對話框選擇檔案。正式程式不開啟偵錯埠。

以一般權限開啟 GUI 時，完整時間線及原生擷取會以相同 EXE 的收集模式要求 UAC。提權程序不建立 WebView，亦不接收輸出路徑或任意命令。每次使用獨立的 Windows 本機具名管道，拒絕遠端連線，核對兩端程序及執行檔。監察時間最長 300 秒。請使用「停止」或正常關窗，避免強制終止正在收集的程序。

預設不發送通知。選擇 Webhook 自動通知後，只傳送統計摘要。MCP 客戶端可能另行轉交查詢結果。WebView2 和系統檔案對話框可能保留平台運作所需的設定、檔案清單或快取。匯出的封包含原始內容，時間線亦可能暴露程序、使用者路徑、機碼及內部網域。選擇本機私密目錄，分享前先檢視及遮蓋。

## 開發驗收

在原始碼目錄執行 [README](README.md) 的建置步驟。桌面互動測試使用 Python Playwright，透過 [WebView2 的本機測試連線](https://learn.microsoft.com/en-us/microsoft-edge/webview2/how-to/playwright) 操作隔離視窗。只有測試子程序使用臨時偵錯埠及獨立資料夾。語法測試需要 Node.js。重建合成封包及獨立驗證才需要 Scapy。

```powershell
$gui = 'target\release\sentineltrace-desktop.exe'
node tests\desktop_filter.js
python -B tests\desktop_ui.py $gui --pcap Example.pcapng --dns-port 53
python -B tests\desktop_limits.py $gui
python -B tests\desktop_history.py $gui
python -B tests\desktop_reputation.py $gui
python -B tests\desktop_intelligence.py $gui --live
python -B tests\desktop_live.py $gui cross
python -B tests\desktop_live.py $gui basic
python -B tests\desktop_live.py $gui close
python -B tests\demo_packets.py
python -B tests\verify_capture.py target\release\sentineltrace.exe Example.pcapng 53
```

以下兩項驗收各需一次 UAC。只在已獲授權的 Windows 測試機執行，先核對 EXE。測試使用指定程序樹、自建檔案、臨時 HKCU 測試機碼及本機環回流量，過程不會執行標記檔案。新建的 `target\v09-…` 目錄含私密驗證記錄，不應放入發行包。

```powershell
$hash = (Get-FileHash -LiteralPath $gui -Algorithm SHA256).Hash
python -B tests\desktop_live.py $gui timeline --sha256 $hash
python -B tests\desktop_live.py $gui packet --sha256 $hash
```

用 `tests/desktop_replay.py` 配合 GUI 路徑、時間線目錄及封包目錄，可進行只讀比對。`tests/desktop_ui.py --screenshots` 需指定新目錄，預覽只使用示例，不能與 `--pcap` 同時使用。
