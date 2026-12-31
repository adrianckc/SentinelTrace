# SentinelTrace v1.1.1 偵測及覆核指南

本頁說明七條事件關聯規則。檔案評分、YARA 和行為異常另見 [程序信譽及基線指南](REPUTATION.md)。事件例外不會停用檔案分析。

偵測引擎以程序實例和事件時間關聯 Windows 活動。桌面版「完整時間線」、即時 `--timeline --detect` 及離線 `--analyze` 使用同一套 Rust 規則。命中代表觀察到值得核對的事件組合。分數是本工具的調查優先次序，並非統計機率、MITRE 評級或惡意判定。引擎不會執行檔案、封鎖連線、終止程序或更改登錄檔。

可從「告警中心」進入 [威脅情報](INTELLIGENCE.md)，用本機指標及 Sigma 單一事件規則覆核同一批資料。這些命中與下列跨事件告警分開統計。例外政策只影響內置規則，情報命中不改變既有評分及例外決定。

## 七條內置規則

分數按每個告警獨立相加，最高 100。0–39 為低、40–69 為中、70–89 為高、90–100 為嚴重。未特別註明的條件均須由同一程序實例在指定時間內完成。時間窗兩端包含在內。`--rules --json` 可列出機器可讀的規則目錄、時間窗、調查建議及參考連結。

| 規則 | 時間窗及必要條件 | 分數及附加訊號 | MITRE ATT&CK 調查方向 |
| --- | --- | --- | --- |
| ST-001 | 已核對 Office 父程序，新啟動的解譯器在 90 秒內成功建立非環回 TCP 連線 | 啟動 45、連線 30。另有 DNS 查詢加 5 | [T1059 命令及腳本解譯器](https://attack.mitre.org/techniques/T1059/) |
| ST-002 | 120 秒內，成功開啟／建立同一 Run 或 RunOnce 機碼，或曾寫入程式檔，之後成功設定該機碼的具名值 | 設定值 50、同一機碼開啟／建立 5、程式檔寫入 25、非環回 TCP 成功連線 10 | [T1547.001 登入啟動機碼及啟動資料夾](https://attack.mitre.org/techniques/T1547/001/) 的機碼部分 |
| ST-003 | 15 秒內同一目錄至少 8 個不同文件路徑，每個先有寫入，再有原路徑的改名要求 | 8 個路徑 55。達 16 個加 25。至少 3 種文件副檔名加 10 | [T1486 資料加密造成影響](https://attack.mitre.org/techniques/T1486/) 的候選訊號 |
| ST-004 | 90 秒內讀取至少 6 個不同文件路徑，其後寫入封存檔路徑，再成功連接非環回 TCP 端點 | 讀取 20、封存檔寫入 20、連線 25 | [T1074.001 本機資料暫存](https://attack.mitre.org/techniques/T1074/001/) |
| ST-005 | 30 秒內同一 DNS 後綴出現至少 10 個不同長首段 | 50。觸發查詢為 TXT 另加 10 | [T1071.004 DNS](https://attack.mitre.org/techniques/T1071/004/) |
| ST-006 | 解譯器或傳輸工具在 90 秒內成功連接非環回 TCP 端點，其後向 Temp、Tmp 或 Downloads 目錄寫入程式檔 | 連線 25、寫入 35。另有 DNS 查詢加 5 | [T1105 工具傳入](https://attack.mitre.org/techniques/T1105/) |
| ST-007 | 90 秒內父程序先寫入腳本，再啟動解譯器子程序。子程序讀取同一路徑後成功建立 TCP 連線。若為環回連線，子程序另須於連線前成功設定登錄值及發出 DNS 查詢 | 父寫入及啟動 10、子讀取 10、非環回連線 35 或環回 5、登錄值 5、DNS 5 | [T1059 命令及腳本解譯器](https://attack.mitre.org/techniques/T1059/) |

ATT&CK 連結指向 MITRE 的技術說明。上表的時間窗、閾值和分數由 SentinelTrace 選定。合法安裝程式、備份、批量轉檔、文件自動化、動態子網域或開發工具也可能符合條件。

## 證據可以支持哪些判斷

- 程序以 PID 和同一次開機的 `birth` 分辨。程序重新啟動、退出或 PID 重用會令歷史失效。父子規則另核對父 PID、`parent_birth`、可比較的建立順序及真正的 `process_start`。`process_present` 只用作初始身份。ST-007 保留子程序啟動時最近的父程序腳本寫入，父程序之後退出仍可追查。
- 程序名稱按檔名比對。Office 包括 Word、Excel、PowerPoint、Outlook、Access 和 OneNote 的 Windows 程序。解譯器包括 PowerShell、cmd、Windows Script Host、Python 和 mshta 的指定檔名。傳輸工具另包括 curl、bitsadmin、certutil 和 wget。完整清單見 `src/detection/input.rs` 及 `rules.rs`。沒有收集命令列、簽署或檔案內容。
- 檔案讀寫要求的 bytes 必須大於 0。檔案路徑將 `/` 換成 `\` 並轉為 ASCII 小寫。沒有嘗試消除符號連結、短檔名或 NT 裝置路徑差異。相同路徑也可能在兩次操作之間換了檔案。文件類型包括常見 Office、文字、圖片、PDF、ODF 和 SQL 副檔名。封存類型包括 zip、7z、rar、cab、tar 和 gz。
- `file_rename_request` 只代表要求改名。讀寫事件可能是要求的 I/O 大小。事件組合無法單獨證明改名成功、內容已加密、腳本曾執行或資料曾經傳送。
- ST-002 限於 `Software\Microsoft\Windows\CurrentVersion\Run` 或 `RunOnce`，包括相應的 Wow6432Node 路徑。可辨認 HKCU、HKLM、使用者 SID、原生根路徑及由 Software 開始的相對路徑。相對路徑可能欠缺上層上下文。工具不讀取值內容，不能確認啟動值是否指向任何已觀察到的檔案。
- 成功連線指 `etw_tcp_connect` 且 `status=0`，目標端口非零。排除未指定地址、多播及 IPv4 有限廣播，辨認 IPv4、IPv6 和 IPv4 映射的環回地址。非環回也包括內聯網。單憑 DNS 查詢無法將域名對應到該 TCP 端點。UDP 保留在時間線，沒有用作上述 TCP 條件。
- ST-005 只統計查詢，忽略結果。首段長 32–63 個字元，至少 8 種不同字元，後綴至少兩段，按首個點後的完整字串分組。只接受 ASCII 英數或連字號的有效標籤，忽略英文字母大小寫及末端單一根點。DNS Client 事件不一定有相應網絡封包。
- 同一規則、程序實例、目標在 60 秒內重複命中，分數沒有增加且抑制狀態相同時，只增加 `duplicates`。較高分數、狀態改變或滿 60 秒會再次發出告警。新分數不會覆蓋舊告警。不同規則的分數不會互相累加。

## 由告警回查事件

桌面版的「告警中心」可按狀態、風險、ATT&CK 編號及程序篩選。按評分細項旁的序號可直接選取原始記錄。「匯出證據」會建立獨立 JSON，包含該告警、相關事件、程序身份及當時的統計。完整重播請另存整份 JSONL。建立誤報例外後，須在「誤報例外」載入檔案才會生效。詳見 [桌面指南](DESKTOP.md)。

完整 JSONL 以 `timeline_start` 開始，原始事件按 `sequence` 排列。每個 `alert` 跟在觸發事件之後，不佔原始事件序號。最後兩列依次為 `detection_stats` 及 `timeline_stats`。

| 欄位 | 用途 |
| --- | --- |
| `alert_id`、`rule_id`、`technique_id`、`reference` | 檔案內識別、規則和 MITRE 參考 |
| `actor`、`actor_sequence` | 觸發者的程序身份，以及其初始快照或程序啟動記錄 |
| `event_unix_us`、`trigger_sequence`、`target` | 觸發時間、原始事件序號及例外所用目標 |
| `score`、`severity`、`factors[]` | 各項 `points`、`reason` 及 `sequences` 可逐項回查，加分可以引用相同證據 |
| `evidence_sequences` | 合併、排序和去重後的證據序號，包括觸發事件 |
| `condition`、`benign`、`review` | 命中條件、常見正常原因及建議覆核項目 |
| `disposition`、`exception` | `active` 或 `suppressed`。如已抑制，附上吻合例外及原因 |

在示例中，ST-007 的證據為 #48、#49、#50、#58、#62、#63。前兩項屬父程序寫入及子程序啟動，其後為子程序讀取、設定測試值、查詢 localhost 及環回 TCP 連線，合計 35 分。按「查看全部」會暫時跨程序顯示證據，按事件列可開啟原始 JSON。

## 管理誤報

1. 先核對程序、目標、時間和獲批准的工作。若只對一次事件有把握，可以保留原始告警，不建立後續例外。
2. 如需限制重複提示，展開「建立誤報例外」。檢視器按所選告警填入規則、程序檔名、目標和當前分數上限。填寫單行原因，選擇 1、7 或 30 日，再下載單一例外。未完成報告不提供匯出。
3. 在下次執行明確指定 `--exceptions FILE`。如需保留多條例外，將每個物件放進同一份 JSON 的 `entries` 陣列並保留唯一 id。使用前審閱檔案。工具不會自動儲存、合併或載入下載檔。
4. 要撤回例外，省略 `--exceptions` 或在下一次執行移除對應物件。原始報告保持不變。重播時會忽略舊有告警和偵測統計，按現有規則及當前例外重新判斷。

```powershell
.\sentineltrace.exe --analyze Example.ndjson --out demo.jsonl
# 覆核 55 分的 ST-003 後，把下載的 JSON 放到目前目錄
.\sentineltrace.exe --analyze demo.jsonl --exceptions review-ST-003.json --out reviewed.jsonl
```

在這個例子中，55 分會被標記為已抑制，80 分會保留為待覆核。`exceptions.example.json` 是已過期的格式範例，單獨載入不會抑制任何告警。

- 限 UTF-8 JSON，版本 1，上限 1 MiB、1,024 條。必須提供 `id`、`rule_id`、`image`、`target`、`max_score`、`expires_unix_s` 及 `reason`。未知欄位、重複 id 或配對範圍、通配符和無效分數會報錯。
- `id` 最多 80 個 ASCII 英數、連字號、點或底線。`image` 只接受檔名，最長 512 bytes。`target` 最長 8,192 bytes。`reason` 最長 512 bytes，不能為空白或包含控制字元。例外原因會寫入符合的告警，請避免放入私人資料。
- 規則 ID、程序檔名及完整目標必須相符，檔名和目標只忽略 ASCII 大小寫。目標直接取自 `alert.target`，部分規則包括端口、值名稱或路徑。`max_score` 為 1 至 100，包含上限。到期時間為 Unix 秒，按分析時本機時鐘比較，達到期限即失效。載入後不會自動重新讀取政策檔。
- 例外沒有綁定簽署、雜湊、帳戶或個別 PID。相同檔名的其他程序也可能符合，建議選擇短期限和最低必要上限。定期檢視已抑制告警。

## 覆蓋與檔案完整性

`detection_stats` 列出已發出的 `alerts`、`active`、`suppressed`、合併次數 `duplicates`、最高待覆核分數 `max_active_score`、規則版本及載入的例外數量。例外總數包括已過期的項目。沒有待覆核告警時最高分為 0。

| 欄位 | 影響 |
| --- | --- |
| `source_loss` | ETW 或應用佇列報失。仍輸出部分結果，命令結束碼為 1 |
| `late_skipped` | 時間早於已處理事件。保留原始記錄，不用作新命中 |
| `identity_skipped` | 身份不明、未見程序初始事件，或身份與現有實例不符 |
| `unresolved_skipped` | 規則所需路徑、機碼或查詢名不能解析。只計算相關事件 |
| `oversized_skipped` | 規則輸入路徑、機碼、值名或查詢名超過 4,096 bytes |
| `evictions` | 達容量上限時略過新程序、截斷腳本歷史或移除關聯、去重記錄 |
| `coverage_limited` | 以上任一項非零或來源報失。即使為 false，仍可能有來源未提供的活動 |

最多追蹤 8,192 個程序，每個程序保留 512 個近期關聯記錄、128 個去重目標及最多 32 個相關父程序腳本。近期關聯記錄合計上限為 65,536，最長回溯 120 秒。單一事件可產生多個關聯記錄。高活動量會縮短有效回溯範圍。

`--analyze` 逐行讀取單次完整記錄，限每行 1 MiB。會檢查來源類型、必要欄位、連續序號、遲到標記和結束統計。格式或讀取錯誤可留下部分輸出，請核對結束碼及最後兩行。`Timeline.html` 讀取上限為 32 MiB，可以查看部分時間線，遇到不一致的告警及引用會拒絕載入。檢視器只顯示檔案中的結果，需要重算時使用 CLI。這些一致性檢查無法認證資料來源。保留原始記錄及獨立雜湊，分享前遮蓋路徑、程序、機碼、端點、DNS 及例外原因。
