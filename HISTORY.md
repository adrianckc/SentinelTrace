# SentinelTrace v1.1.2 歷史調查

v1.1 HTML 報告以快照呈現。使用目錄前往各章，章末可返回目錄。每個工作階段各自列出首末事件相距秒數及來源提供的非零遺失、未解析或逾時跳過統計。這些數字不可合併為遺失總數。資料來源標記為 live 只表示建立記錄時使用即時收集，開啟報告不會啟動監察。JSON 匯出結構維持不變。

每次監察完成後，可將事件、告警或封包存入本機 SQLite。重新啟動程式後，在左方選擇「歷史調查」即可搜尋、跨階段比較、重開證據及匯出報告。

[便攜版及整合指南](INTEGRATIONS.md) 說明如何從 MCP 限制工作階段及使用 Webhook 傳送指定工作的統計。先核對「整合設定 → 資料位置」，避免選錯歷史庫。

**預設不封存。** 首次保留資料前，到「整合設定 → 資料保護」建立 SQLCipher 歷史庫。這個檔案可包括完整原始封包及匯入的事件欄位。請只使用獲授權資料，每部擷取主機使用獨立資料庫，保存在有存取限制的本機資料夾。升級及備份請看 [資料保護指南](PROTECTION.md)。

[工作階段](Preview/History.png)　·　[組合搜尋](Preview/Search.png)　·　[封包配對](Preview/Pairing.png)　·　[窄視窗](Preview/Narrow.png)　·　[報告預覽](Preview/Report.png)　·　[離線示例報告](Example-report.html)

## 跨工作階段情報比對

載入 [本機情報包](INTELLIGENCE.md) 後，在「工作階段」選擇 1 至 20 項，按「情報比對」。命中按規則或指標分組，點擊證據返回所屬記錄。比對使用本次啟用的內容和期限，重算時核對封存摘要，不改變 SQLite。匯出調查報告時，勾選「按目前情報包重新比對，附上命中及證據」才會加入這一節。隨附教學包和以下三個工作階段的範例有 59 次命中。

```powershell
.\sentineltrace.exe --db .\Practice.sqlite3 hunt --sessions 1,2,3 --intel Example-intel.json
.\sentineltrace.exe --db .\Practice.sqlite3 report --sessions 1,2,3 --intel Example-intel.json --out Combined.html
```

## 程序分析及基線

首次封存已檢查的本機程序時，會在同一交易加入可選的 `inspections` 資料表及索引。v0.6 資料庫可以直接唯讀搜尋，讀取時不會升級或補掃舊檔案。預設不學習任何工作階段。已儲存的分析與工作階段摘要、序號及樣本確認時間以另一份 SHA-256 一起核對。這項檢查用於發現不一致，沒有防止能重寫整個資料庫的人更改內容。

使用 [程序信譽及基線指南](REPUTATION.md) 所列的 `profiles`、`profile`、`learn`、`unlearn` 及 `baselines` 操作。已建立的基線影響重新檢視時的行為比較，不會更改既有事件告警。報告的 `profiles` 只附上所選工作階段的分析及歷史彙總數據，不會附加其他階段的原始事件。

## 用教學檔試一次

下列 `Practice.sqlite3` 教學指令沿用明文 SQLite，請只使用內置示例。自己的調查記錄請先建立加密庫，用 `.secure.sqlite3` 結尾的檔名，或使用 `@portable` 的新庫預設值。

1. 在解壓後的目錄開啟 PowerShell，執行 `.\sentineltrace-desktop.exe --db .\Practice.sqlite3`。請使用未存在的檔名，以便跟隨下文的工作階段編號。全程不需要 UAC 或網絡。
2. 在「歷史調查」按「存入目前記錄」。開場示例已代換識別資料，共 64 筆事件及 3 項告警，儲存後成為 S1。
3. 依次開啟 `Example.network.ndjson` 和 `Example.pcapng`。每次開啟一份檔案後，立即到「歷史調查」按「存入目前記錄」，兩次「同機標籤」均填入 `offline-demo`。此兩份合成教學檔成為 S2 及 S3，共 11 筆事件和 39 個封包。
4. 勾選 S2 及 S3，按「跨階段關聯」。點選 `sentinel.test` 的「查看記錄」會看到 13 筆命中，包括 1 次 DNS 查詢事件及 12 個帶 DNS 問題的封包。兩個來源可能觀察到同一次活動。
5. 在「歷史搜尋」重設條件，選擇 PID `3200`、端口 `53`、協定 `UDP` 及配對「單一候選」。有 6 個結果。按「定位」回到封包，點選「配對依據」或下方候選程序，再按「查看來源事件」，核對相應網絡事件。
6. 回到「工作階段」，選取三個階段，按「匯出調查報告」，輸入標題、備註及格式。關閉後用相同 `--db` 路徑重開，按「核對完整性」驗證已儲存記錄。

S1 與 S2、S3 使用不同的示例來源。時間或名稱重複不表示它們屬同一宗活動。

## 真實監察及封存

| 目的 | 做法 |
| --- | --- |
| 每次決定是否保留 | 「開始監察」內勾選「本次完成後存入本機歷史庫」。每次開啟對話框都要重新選擇 |
| 先檢視再保留 | 等待收集或載入完成，在歷史調查按「存入目前記錄」。會保存整次記錄，包含在事件檢視器被篩走的項目 |
| 同時觀察封包及程序 | 在「封包擷取」限制介面、對端及端口，勾選「同步觀察指定 PID」，選擇仍在執行的目標。Windows 只會要求封包收集器提升權限，網絡 ETW 觀察在一般權限進行 |
| 暫時配對 | 只勾選同步觀察，配對在記憶體進行。更換工作階段或關閉程式後捨棄。手動封存可一併保留封包及對應的網絡觀察 |
| 另設個案庫 | 便攜版新庫預設為 `Data\history.secure.sqlite3`，一般模式為 `%LOCALAPPDATA%\SentinelTrace\history.secure.sqlite3`。若只有舊的 `history.sqlite3` 則維持原路徑並提示轉換。用 `sentineltrace-desktop.exe --db "D:\Cases\Review.secure.sqlite3"` 指定另一位置 |

**指定 PID 只限制網絡觀察。** 封包按介面、端口及對端篩選，同一範圍仍可能有其他程序的流量。配對在結束後進行。請等候「正在整理」結束，查看歷史編號及狀態。若儲存失敗而畫面仍保留完整記錄，先另存檔案或排除鎖定、容量和權限問題後再試。若收集或讀取失敗，不會封存部分記錄。來源有報失但結構完整的時間線可封存，查閱時應留意「覆蓋受限」。

同一視窗可查閱一份記錄。歷史庫工作在背景執行，同時只處理一個要求。重新整理可讀取另一視窗新增的工作階段。若另一視窗剛加入配對資料，請重開相應封包以載入更新。原有 JSONL、PCAP 及 PCAPNG 不會因匯入而改寫。

## 搜尋及關聯

- 「工作階段」按存入次序由新至舊列出。S 編號只在目前資料庫內有效，`#` 序號只在該階段內有效。點名稱可查看起訖時間、來源、同機範圍、狀態及 SHA-256。
- 「歷史搜尋」按事件時間由新至舊列出，每頁 75 筆。關鍵字是忽略大小寫的字面子字串，涵蓋程序、操作、路徑、機碼、端點、DNS、規則及單一候選的網絡事件。沒有搜尋原始封包內容。可加上階段、分類、PID、端口、協定、時間、配對、告警分數及狀態。時間按香港時間輸入，首尾整分鐘均包括。一般搜尋涵蓋全庫，指定階段或從線索進入可收窄範圍。
- 事件總數含封包，不含起始行、統計及告警。搜尋可同時列出告警，因此教學庫顯示 114 筆事件及 117 筆搜尋結果。分數及抑制條件搜尋的是告警本身。封包的 PID 來自候選，原始事件仍按記錄顯示。
- 「跨階段關聯」比較已選範圍，未勾選時比較全部。相同正規化值必須在至少兩份不同來源出現。按「查看記錄」可回到原始事件。程序名稱、相同端點、檔案或機碼可能被不同程式共用，不能單獨判定威脅。七條行為規則仍在單一完整時間線內計算，跨階段線索不會自動加分。
- 線索欄位包括 DNS 名稱（移除末端根點）、協定及端點（網絡事件取遠端，封包取雙方）、檔案路徑（統一斜線）、機碼、程序名稱、規則 ID 及目標。轉為小寫，略過空字串、控制字元及超過 4,096 UTF-8 bytes 的值。裝置路徑與磁碟代號未互換，相對機碼及別名可能造成重複或遺漏。

## 如何判讀封包候選

只有協定、兩端 IP、兩端端口、觀察範圍及時間同時符合，才會考慮配對。用 PID、建立識別值 `birth` 和忽略大小寫的程序名稱區分候選，並核對已知程序起訖時間。封包和來源事件均須在可用身份時段內。

| 方法 | 可用事件 | 事件相對封包時間 |
| --- | --- | --- |
| `timeline_etw` | 完整時間線的程序身份及網絡事件 | 成功 TCP connect／accept ±2 秒，UDP send／receive ±250 毫秒並核對方向 |
| `bracketed_etw` | 指定 PID 的網絡事件，開始及之後的觀察確認同一身份，且統計沒有報失 | 同上，另限於已核實的觀察時間 |
| `snapshot` | 擁有者標示為 `matched`、建立識別值一致、雙端完整且狀態為 `ESTABLISHED` 的 TCP 快照 | ±500 毫秒 |

- `matched` 表示單一候選。優先使用 ETW，再取時間最接近的證據。時間差為網絡事件時間減封包時間，負值代表事件較早。
- `ambiguous` 表示多個程序實例、另有未能核對身份的衝突觀察，或同一時間窗的觀察超過 128 筆。`unmatched` 表示沒有足夠證據。兩者都不會指派 PID。不能從 PID、單一端口、DNS 名稱或接近時間獨立判斷擁有者。
- 自動配對只反映可見的活動。長連線、程序提早結束、端口重用、時鐘誤差、非對稱流量、NAT、VPN、缺少事件及來源丟失皆可能令候選有誤。即使單一候選也需覆核。
- 本機即時記錄、內置示例及外部匯入分開處理。外部檔案須明確指定相同標籤，且應來自同一部主機、同一次開機及一致的時鐘。標籤保留大小寫，最多 96 UTF-8 bytes。留空只做索引。來源和身份欄位由匯入者提供，無法驗證其真確性。
- 先匯入封包或先匯入網絡事件均可。加入重疊的同機資料時會重新計算，原有單一候選可能變為有歧義。歷史報告反映匯出當刻的配對狀態。

## 命令列

在 Windows 套件內使用一般權限 PowerShell。`--db` 放在第一個參數，緊接資料庫路徑及單一操作。以下指令在個人本機資料夾建立一個全新的示例庫。CLI 會輸出 JSON，匯入結果的 `saved[].id` 是可用的工作階段編號。

```powershell
$cli = '.\sentineltrace.exe'
$case = Join-Path $env:LOCALAPPDATA ('SentinelTrace\Demo-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $case | Out-Null
$db = Join-Path $case 'demo.sqlite3'
& $cli --db $db import --demo
& $cli --db $db import Example.network.ndjson --host offline-demo
& $cli --db $db import Example.pcapng --host offline-demo
& $cli --db $db sessions
& $cli --db $db search --category packet --pid 3200 --port 53 --protocol UDP --pairing matched
& $cli --db $db search --rule ST-007 --disposition active --min-score 30
& $cli --db $db related --sessions '2,3' --kind dns
& $cli --db $db search --kind dns --value sentinel.test
& $cli --db $db search --session 2 --seq 2
& $cli --db $db verify
& $cli --db $db report --sessions '1,2,3' --title '示例覆核' --notes '只供練習' --out (Join-Path $case 'report.html')
& $cli --db $db report --sessions '1,2,3' --out (Join-Path $case 'report.json')
& $cli --db $db export 1 --out (Join-Path $case 'review.jsonl')
& $cli --db $db export 3 --out (Join-Path $case 'frames.pcapng')
.\sentineltrace-desktop.exe --db $db
```

`--db --help` 列出所有操作。`--from-us` 及 `--to-us` 採 Unix 微秒，包含上下界。`--limit` 為 1 至 200，預設 75，`--offset` 從 0 開始。`--kind` 和 `--value` 配合 `search` 時，值須與 `related` 的正規化結果完全相同。匯入封包可加 `--dns-port N`。匯入時間線可加 `--exceptions FILE`。匯出檔案或報告必須使用新檔名。

## 重播、調查報告及私隱

**歷史決定與重新分析**　載入外部完整時間線時忽略檔內告警，按當前規則及已載入的例外重新計算。歷史搜尋及報告使用第一次封存時的告警和覆核狀態。重開完整時間線時會用現有規則及目前視窗的例外重算，CLI `export` 使用預設政策。若要保存當時的決定，請保留資料庫、原始來源和報告。PCAPNG 匯出保留原始封包及微秒時間，重新封裝後的介面及註解可能不同。

**報告範圍**　選取 1 至 20 個階段。報告按所選階段整體匯出，搜尋條件只協助定位。配對狀態會反映同庫的其他觀察，只有證據階段也被選取時，才會附上候選身份、時間差及來源位置。HTML 可離線開啟及列印，JSON 格式為 `sentineltrace.investigation.v1`。標題上限 256 UTF-8 bytes，備註上限 8 KiB。

| 章節 | 收錄內容 |
| --- | --- |
| 來源及完整性 | 工作階段統計、收集健康、版本及記錄 SHA-256 |
| 程序信譽及行為基線 | 已存檔案 SHA-256、簽署、規則及評分、基線門檻、最多 32 項異常及代表事件序號 |
| 本機威脅情報 | 選填。情報包摘要、比對統計及按等級排序的首 256 組命中，每組最多 6 筆證據。HTML 可展開「Sigma 規則覆蓋」，JSON 的 `intelligence` 亦列出各規則身份及統計 |
| 告警及證據 | 先列待覆核項目，再按分數排序，最多 100 項告警。保留觸發點、規則、ATT&CK、評分原因、證據及程序身份序號，最多 5,000 筆不同證據 |
| 跨階段線索 | 按不同來源數及命中次數排序，最多 100 項，列出每個階段首筆證據 |
| 封包與程序 | 依時間列出首 250 個封包、比對狀態及可用依據 |
| 事件時間線 | 所選範圍首 150 筆事件。表格目標摘要最長 512 字，程序名稱最長 256 字 |

報告列明各節實際收錄及總計。程序分析和告警內容合計超過 8 MiB 或連同證據 16 MiB 時請縮小範圍。報告省略封包原始位元組，仍可包含帳戶路徑、程序、端口、網域、機碼、標籤和調查備註。檔名、路徑和報告內容均應在分享前檢查。請勿公開未處理的本機資料庫、封包或報告。

## 儲存及核對

- 每個工作階段最多 50,000 行或 64 MiB，包含起始、告警和統計行。匯入檔案上限 128 MiB，JSON 行上限 1 MiB。程序和網絡封存須有 `basic_start` 及 `basic_stats`，舊式命令列快照不能作完整封存。
- Windows 內附 SQLCipher 4.22.0（SQLite 3.55.0），由 [rusqlite](https://docs.rs/rusqlite/latest/rusqlite/) 呼叫。資料庫使用 `application_id=0x53545243`、`user_version=1`。每次寫入以一個 [SQLite 交易](https://sqlite.org/transactional.html) 同時處理記錄、索引、跨階段指標及配對。鎖定等候約 3 秒，長查詢設有 SQLite 進度檢查。出現忙碌提示可在寫入結束後重試。查詢和報告只讀取現有資料庫。
- 同一範圍內相同內容只保留第一次封存。去重依據是按序號儲存的事件 JSON，或封包時間、鏈路類型、原始長度及位元組。只改檔名、例外、封包解碼端口或結尾統計，不會變成新的獨立觀察。不同標籤可分開保存同一來源，重複來源不會增加關聯中的不同來源數。
- 「核對完整性」檢查 SQLite 結構、外鍵、記錄位置、數目和 SHA-256。雜湊按儲存次序包含每行 UTF-8 JSON 的長度及內容，再接封包長度及位元組。長度以 8 bytes little-endian 表示，沒有封包時填 8 個 `FF`。這是封存記錄的校驗值，與原始檔案的 SHA-256 不同。未涵蓋所有衍生索引或標籤，亦沒有外部簽署，無法排除蓄意改寫。只開啟自己建立或可信來源的資料庫，相關背景見 [SQLite 安全建議](https://sqlite.org/security.html)。
- 程式沒有自動刪除舊記錄的機制。建議按個案分庫，留意磁碟空間。備份前先正常關閉所有使用該庫的視窗及命令列程序。遇到異常中止請保留資料庫及旁邊的日誌檔，先在本機保留完整副本，勿單獨刪除日誌。不要直接修改資料表。
- Linux 只預留離線 CLI 路徑。需系統 SQLite 和 [JSON 函數](https://sqlite.org/json1.html) 支援，桌面及即時收集仍限 Windows。

## 驗收工具

在原始碼根目錄完成正式版建置後執行。前兩項只讀寫隔離示例，GUI 及報告測試分別使用 WebView2 及 Chrome。跨階段實測只觀察自建測試程序的本機活動。需要提升權限的完整時間線及封包驗收請先閱讀 [桌面指南](DESKTOP.md)。

```powershell
$cli = 'target\release\sentineltrace.exe'
$gui = 'target\release\sentineltrace-desktop.exe'
python -B tests\history.py $cli
python -B tests\history_limits.py $cli
python -B tests\desktop_history.py $gui
python -B tests\report_view.py $cli
python -B tests\desktop_live.py $gui cross
# 提權實測完成後，每次選擇該次輸出的獨立目錄
$lab = Read-Host 'Path of a completed v1.0 test directory'
python -B tests\desktop_live_archive.py $gui $lab
```
