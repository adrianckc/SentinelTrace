# SentinelTrace v1.1.1 本機威脅情報及 Sigma

在「威脅情報」載入你已審閱的指標或規則，找出值得覆核的事件。可以對照即時監察、已完成的記錄、離線封包、過往工作階段及曾經檢查的檔案雜湊。資料由你提供。程式沒有預載惡意名單、背景更新、網上查詢或自動封鎖功能。

## 用隨附示例試一次

1. 以一般權限開啟 `sentineltrace-desktop.exe`。選擇「威脅情報」→「載入教學示例」。若已有情報包，先按「另存情報包」保留修改，再從「載入」取代。示例亦隨附在 [Example-intel.json](Example-intel.json)。
2. 「本次命中」顯示 64 項事件、5 次命中及 4 組結果。檔案指標引用 #2 和 #3，登錄值規則引用 #58，DNS 指標和 DNS 規則各引用 #62。按證據列可跳到原始事件。原本的 3 項告警仍然保留。
3. 選擇「Sigma 規則」，編輯「本機測試程序查詢 localhost」。按「驗證及試跑」可看到 1 項適用、1 次命中。將 `QueryName` 改作 `CommandLine` 再試，程式會指出此來源不支援該欄位。取消即可保留原規則。
4. 按頂端「開啟」選擇 `Example.pcapng`。39 個合成封包均涉及教學網段，另有 6 次 DNS 請求命中，共 45 次。在「程序信譽」檢查 [無害標記檔](Example-marker.txt)，可獨立核對一次 SHA-256 命中。
5. 如需跨次比較，按 [歷史調查](HISTORY.md) 建立三個教學階段，勾選 S1 到 S3，按「情報比對」。在「歷史比對」核對 114 項事件、51 次 IOC 及 8 次 Sigma 命中。匯出調查報告時，另行勾選「按目前情報包重新比對，附上命中及證據」。查看 [示例報告](Example-report.html)。

[命中及證據預覽](Preview/Intelligence.png)　·　[規則試跑預覽](Preview/Sigma.png)　·　[實機驗證](VERIFICATION.md)

## 工作方式

- 初次啟動不會啟用情報包。按「載入」選擇本機 JSON、CSV 或一條 YAML 規則。已有情報包時可以「合併檔案」或「以檔案取代」。會先驗證整份內容，重複編號或指標、無效規則、超限均會拒絕，保留原有情報包。
- 「IOC 清單」及「Sigma 規則」可新增、修改、停用、啟用和移除項目。「驗證及試跑」只檢查草稿和當前記錄。「套用至本視窗」才會改變這個視窗的比對。按「另存情報包」建立新的 JSON，關窗後須重新載入。保留來源、日期及已審閱的原檔，避免以教學資料作正式判定。
- 載入後才開始監察也可以。桌面版在背景逐批處理收集器提交的事件。收集中的數字屬暫時結果，遇到記錄錯誤會撤回。重開檔案時要通過原有格式檢查。事件檢視器的顯示篩選不會縮小比對範圍。
- 期限以每次比對開始時的時鐘為準，整次比對保持一致，亦適用於舊事件。到期或來源有變時可按「重新比對」。匯出命中及附加情報的調查報告會重新計算，數量可能有變。保存當時的包和輸出，才可核對當時的評估時間。
- 「歷史調查」每次明確選擇 1 至 20 個工作階段。讀取時核對記錄和已封存的程序分析摘要。沒有新的資料表或背景補掃。輸入的 IOC、規則和命中不會改動原始資料、誤報例外、內置規則分數、程序信譽或基線資格。加入基線前仍應自行覆核。
- 「匯出命中」建立 JSON。工具只建立新檔案。匯出的情報包可包含完整規則、指標、內部來源和備註。命中與報告可包含路徑、網域、IP、機碼、檔案雜湊及 PID。請放在私密本機目錄，分享前覆核。

## 命令列

在解壓目錄開啟 PowerShell。所有 `--out` 路徑須未被使用。下列離線操作不需要系統管理員權限。

```powershell
$cli = '.\sentineltrace.exe'
& $cli --intel Example-intel.json
& $cli --intel Example-intel.json --scan Example.ndjson --out findings.json
& $cli --intel Example-ioc.csv --scan Example.pcapng
& $cli --intel Example-sigma.yml --scan Example.ndjson
& $cli --inspect Example-marker.txt --yara Example.yar --intel Example-intel.json
.\sentineltrace-desktop.exe --intel Example-intel.json --open Example.pcapng
```

`--intel` 單獨使用會輸出驗證摘要。`--scan` 接受完整時間線、桌面程序及網絡記錄、PCAP 及 PCAPNG。另加 `--dns-port N` 可識別特定測試端口。單次檔案或 PID 檢查將比對結果放在 `intelligence`。指定 PID 的 `observe` 收集完成並封存後才回傳結果。以下沿用教學用 `Practice.sqlite3` 的三個階段。

```powershell
& $cli --db .\Practice.sqlite3 hunt --sessions 1,2,3 --intel Example-intel.json
& $cli --db .\Practice.sqlite3 report --sessions 1,2,3 --intel Example-intel.json --out Review.html
& $cli --db .\Practice.sqlite3 report --sessions 1,2,3 --intel Example-intel.json --out Review.json
```

## IOC 格式

[CSV 範例](Example-ioc.csv) 的第一行為欄名。亦可編輯 JSON。最小示例如下。

```json
{
  "schema": "sentineltrace.intel.v1",
  "indicators": [
    {
      "id": "TEST-01",
      "kind": "domain",
      "value": "sentinel.test",
      "source": "Local teaching example",
      "confidence": 100,
      "level": "low",
      "include_subdomains": true
    }
  ],
  "rules": []
}
```

| 欄位 | 要求 |
| --- | --- |
| `id` | 必填。1 至 64 個 ASCII 英數、底線、連字號或句點。與整包所有規則的編號比較，不分大小寫 |
| `kind`、`value` | 必填。類別用下表的小寫名稱，值最多 1,024 bytes。同類別的正規化值不可重複，停用項目亦計算 |
| `source`、`confidence` | 必填。來源最多 128 bytes。可信度是提供者填寫的 0 至 100 整數，不能當作判定惡意的機率 |
| `level` | 必填。可用 `informational`、`low`、`medium`、`high`、`critical` |
| `enabled`、`include_subdomains` | 可省略，預設分別為 `true` 和 `false`。只有 `domain` 可以納入子網域 |
| `expires_unix_s` | 可省略。使用正整數 Unix 秒。無到期日可在 CSV 留空或 JSON 用 `null`。桌面編輯器及顯示時間為 HKT |
| `note` | 可省略。最多 512 bytes 單行文字。備註保留於情報包，命中摘要不包括此欄 |

| 類別 | 配對範圍 |
| --- | --- |
| `domain` | DNS 查詢名及已解讀封包中的問題名稱。ASCII 或 Punycode，忽略大小寫及一個結尾點。子網域以標籤邊界比對，`a.sentinel.test` 可符合 `sentinel.test`，`xsentinel.test` 不符合 |
| `ip`、`cidr` | IPv4／IPv6 的任一端。CIDR 必須為網絡位址，例如 `198.51.100.0/24`。包括沒有已知發起方向的網絡快照 |
| `image` | 只對照主機事件可見的程序檔名。不以名稱推斷程式身份 |
| `file`、`registry` | 精確比對事件路徑或機碼。統一路徑分隔符及大小寫，不展開環境變數、不推斷裝置磁碟代號或機碼別名。缺少可靠機碼的相對及未解決項目不作機碼比對 |
| `sha256` | 64 位十六進制。使用單次檢查、目標程序檢查或封存分析中的檔案摘要。重播時不會沿事件路徑讀取磁碟檔案 |

每項 IOC 每個事件最多計一次，即使兩端都符合。不同指標、不同規則或同一活動的不同事件可以各自計數。
## Sigma 編輯器及欄位

支援 [Sigma 規則規格](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) 及 [修飾符](https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html) 中能映射至本工具的**單一事件子集**。第三方規則可能假設不同的 Sysmon、Windows 或產品欄位。先在編輯器試跑並核對原始事件。遇到不支援的語法或欄位，應重新評估資料來源和判斷條件，避免直接刪掉限制。

每份 `.yml` 或 `.yaml` 只放一條規則，或把 YAML 原文存進 JSON `rules` 陣列的 `{"enabled":true,"yaml":"…"}`。`enabled` 預設為 `true`。隨附的 [DNS 規則](Example-sigma.yml) 已在教學包內，請單獨載入。以下是另一條可以在 `Example.pcapng` 試跑的教學規則。

```yaml
title: 教學網段的 DNS 請求
id: b4f992c9-3539-4201-ab78-4a6c64e3a190
status: test
logsource:
  category: packet
detection:
  request:
    DestinationIp|cidr: '198.51.100.0/24'
    DestinationPort: 53
    QueryName|endswith: '.test'
    Response: false
  condition: request
level: informational
```

必須有 `title`、`logsource.category` 及 `detection.condition`。可省略 `product` 或設為 `windows`。不接受指定 `service`。`id` 建議使用唯一 UUID，省略時按 YAML 雜湊首 16 位產生本機編號。`level` 預設 `informational`，另支援 `author` 和最多 32 個 `tags`。`status`、`references`、`falsepositives` 等說明資料不會自動執行、前往連結或抑制命中。

所有類別可用 `EventType`，值為事件的原始 `event` 名稱。主機事件另支援 `ProcessId` 及 `Image`，實際內容視收集來源而定。`Image` 只有檔名，故 `Image|endswith: '\python.exe'` 只會符合完整檔名 `python.exe`。不支援完整執行路徑、命令列或父程序檔名。下表中 `process_snapshot` 及 `packet` 為本機擴充類別。

| `category` | 適用記錄 | 可用額外欄位 |
| --- | --- | --- |
| `process_creation` | `process_start` | `ParentProcessId` |
| `process_snapshot` | `process_present`、`process_seen` | `ParentProcessId` |
| `process_termination` | `process_exit` | 無 |
| `network_connection` | ETW TCP 連接、接受及 UDP 收發，發起方向依事件判斷。快照及斷線不參與此類別 | `SourceIp`、`DestinationIp`、`SourcePort`、`DestinationPort`、`Protocol`、`Initiated`、`Status` |
| `dns_query` | `etw_dns_query` | `QueryName`、`QueryType` |
| `file_event` | `file_*`，包括操作要求。可用 `EventType` 再限定 | `TargetFilename`、`Bytes` |
| `registry_set` | `registry_set_value` | `Key`、`ValueName`、`TargetObject`、`Status` |
| `registry_event` | `registry_*` | 同上，`TargetObject` 在有值名稱時將它接在機碼後 |
| `packet` | 封包中可解讀的欄位，沒有 PID 或程序名 | 來源和目的 IP、端口及 `Protocol`，另有 `QueryName`、`QueryType`、`Response` |

主機 `QueryType` 及封包 `QueryType` 使用十進制數字。`Initiated: true` 表示 TCP 連接或 UDP 發送，`Response: false` 表示已解碼的 DNS 請求。請另行核對 `Status` 和事件類型，發出要求不能證明操作成功。應先區分 DNS 封包和 Windows DNS Client 事件。

- 同一組欄位用 AND，多組欄位清單用 OR，每個欄位的值清單預設用 OR。每個欄位 1 至 64 個值，每項單行純量最多 512 bytes。數字及布林值按文字比對，建議使用十進制與小寫 `true`、`false`。
- 預設忽略大小寫。支援 `*`、`?`、`contains`、`startswith`、`endswith`、`cased`、`all`。`all` 最少需要兩個值。`cidr` 只供 `SourceIp`、`DestinationIp`。用 YAML 單引號保留反斜線，`\*`、`\?` 可匹配字面符號。
- 需要 1 至 32 個選擇條件。`condition` 支援小寫 `not`、`and`、`or`，按此先後次序運算，可用括號、`1 of them`、`all of them` 或 `1 of sel*`、`all of sel*`。`them` 略過底線開頭的名稱。所有選擇條件須被引用。表達式上限 1,024 bytes、128 個詞元、12 層。
- 缺少欄位時結果為未知，`not` 不會把未知變成命中。若另一條件已足以判斷整體真假，仍使用該判斷。沒有適用事件和適用但缺少必要欄位有不同涵義。
- 不支援任意正規表達式、跨事件 Sigma correlation、聚合、自由文字搜尋、動態程式碼、YAML 多文件、錨點、別名、合併鍵及重複鍵。跨事件行為請參閱 [七條內置關聯規則](DETECTION.md)。

## 結果、上限及重現

- 本機檔案使用 UTF-8，可有 BOM。原檔及正規化後各限 384 KiB，最多 1,000 項 IOC、32 條規則及合共 512 個 Sigma 配對值。每份 YAML 上限 16 KiB、2,048 個解析事件和 10 層結構。解析使用 [Saphyr](https://docs.rs/saphyr-parser/0.5.0/saphyr_parser/) 及 [csv](https://docs.rs/csv/1.4.0/csv/struct.ReaderBuilder.html)。
- `sentineltrace.hunt.v1` 輸出包含 `as_of_unix_s`、`pack_sha256` 及統計。情報包摘要依正規化後的緊湊 JSON 計算，等同「另存情報包」實際寫入的 bytes。原始 CSV、YAML 或有縮排的 JSON 雜湊可與此值不同。個別 Sigma 摘要使用去除 BOM 並將 CRLF 改為 LF 後的規則內容。
- `stats` 區分事件、檔案分析、未解碼封包、來源受限及資料不足次數。`rule_coverage` 依情報包規則次序列出編號、類別、規則雜湊及啟用狀態。`eligible`、`hits`、`unknown` 分別代表適用事件、命中及資料不足次數。停用規則三者均為零。`source_limited` 只反映已知記錄提示，不能排除來源未報告的遺漏。
- `total` 及 `group_count` 涵蓋全部命中。按等級由高至低、同級依包內次序保留首 256 組，每組保留首 6 次證據，觀察摘要上限 256 字。Sigma 證據列出符合的選擇條件，純否定命中可能為空。請按工作階段、序號、時間和 PID 返回原始記錄核對。檔案檢查證據沒有事件序號。
- 在已建置的原始碼目錄執行以下測試。省略 `--live` 可略過即時監察。實機部分只使用自建本機測試程序及環回流量，需要 Windows、網絡 ETW 權限和 Python。桌面驗收另需要 Playwright 及 WebView2。

```powershell
python -B tests\intelligence.py target\release\sentineltrace.exe --live
python -B tests\desktop_intelligence.py target\release\sentineltrace-desktop.exe --live
```
