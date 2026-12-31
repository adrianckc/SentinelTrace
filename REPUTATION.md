# SentinelTrace v1.1.1 程序信譽與行為基線

## 先試一個無害例子

以一般權限開啟 `sentineltrace-desktop.exe`，按「程序信譽」→「單次檢查」。先從「YARA 規則」載入 [Example.yar](Example.yar)，再按「選擇檔案」開啟 [Example-marker.txt](Example-marker.txt)。預期會看到 `ST_Test_Marker` 和 `Example_Local_Tag`。第一項是 0 分的測試標記，第二項因為屬於自訂命中而加 35 分。兩者都只用來示範。移除自訂規則後重新檢查，就只會命中測試標記。

也可按「選擇程序」按名稱或 PID 搜尋。單次檢查只保留在這次視窗內，會讀取已存在的本機歷史摘要，毋須為此建立資料庫。核對雜湊時可填寫由可信且獨立途徑取得的 64 位 SHA-256。純粹自行計算相同來源的雜湊只適合測試操作。

![程序信譽檢查入口](Preview/Reputation.png)

載入 [威脅情報](INTELLIGENCE.md) 後，檢查結果亦會與啟用中的 SHA-256 指標比對。例如 `.\sentineltrace.exe --inspect Example-marker.txt --yara Example.yar --intel Example-intel.json` 會回傳兩條 YARA 命中及一項 `LAB-HASH`。兩者分開列出。情報結果不會增加程序信譽分數或自動決定基線收錄。

## 用自己的工作階段建立基線

1. 選擇「開始監察」及「程序及網絡」或「完整時間線」。選定一個正在執行的程序，保留檔案檢查選項。先做 10 至 30 秒正常工作，待監察自然完成。只有完整時間線收集器需要 Windows UAC，信譽分析留在一般權限程序。
2. 需要保留記錄才勾選「本次完成後存入本機歷史庫」，或完成後到「歷史調查」按「存入目前記錄」。沒有儲存時可使用現有基線作比較，本次記錄不會寫入資料庫。封存會保存檔案路徑、雜湊、簽署摘要、規則名稱、特徵及事件。請先[建立或解鎖加密歷史庫](PROTECTION.md)。舊版普通 SQLite 及另存報告仍是明文。
3. 到「程序信譽」→「本次監察」或「已存分析」。先核對來源、SHA-256、簽署、規則及實際事件，確定正常才按「加入基線」。樣本不會自動加入。可隨時在「基線樣本」撤回，原始事件保持不變。
4. 為同一版本程式重複至少三次。每次需獨立啟動，使用相同監察模式，時間互不重疊。第 4 次監察完成後會自動比較。由「告警中心」、程序樹內的根程序或「程序信譽」開啟結果。按異常旁的事件序號查看實際證據。
5. 搜尋完整 SHA-256，可對照不同檔名下相同內容的記錄。「歷史調查」匯出的 HTML 及 JSON 包含所選階段的信譽、覆核理由、行為比較及異常證據。報告記錄匯出時的比較結果。事後改動基線，再檢視的結果可能不同。

全機監察、封包配對、匯入檔案、舊資料庫和內置示例不會觸發程序檔案檢查或取得學習資格。重新開啟封存只讀當時保存的資料，不會按歷史路徑另行掃描。

## 命令列

在解壓縮的套件目錄內使用 PowerShell。以下單次檢查沒有資料庫寫入，`--out` 只接受新檔名。Windows 受保護程序可能拒絕讀取。Linux 僅提供離線檔案 SHA-256、YARA 及既有的離線分析路徑。

```powershell
$cli = '.\sentineltrace.exe'
& $cli --inspect Example-marker.txt --yara Example.yar
& $cli --inspect-pid $PID
$expected = Read-Host 'Expected SHA-256'
& $cli --inspect .\sentineltrace.exe --expect-sha256 $expected --out inspection.json
```

以下 `observe` 會以一般權限執行指定 PID 的程序及網絡監察，並將成功完成的記錄直接寫入所選 SQLite。`--seconds` 為 1 至 300，建議留足時間取得完整 5 秒觀察。可以另外指定 `--yara FILE` 及 `--expect-sha256 HEX`。失敗的檔案檢查會令這個 CLI 操作停止。桌面模式下則顯示警告，繼續嘗試收集事件。

```powershell
$db = Join-Path $PWD 'review.sqlite3'
$targetPid = Read-Host 'Target PID'
& $cli --db $db observe $targetPid --seconds 15
& $cli --db $db profiles
$sid = Read-Host 'Session ID'
& $cli --db $db profile $sid
& $cli --db $db baselines
& $cli --db $db verify
& $cli --db $db report --sessions $sid --out review.html
```

覆核後才使用 `--db FILE learn ID`。撤回用 `--db FILE unlearn ID`。重複執行同一動作不會增加樣本數。`profiles` 及 `baselines` 支援 `--sha256 HEX`、`--offset N` 和 `--limit 1..200`。`profile` 顯示完整個別分析，`profiles` 的 `file_score` 只包括檔案部分。

## 檔案身份與簽署

- 先按 PID 和建立識別值核對程序，使用 `PROCESS_QUERY_LIMITED_INFORMATION` 查詢映像路徑，完成後再比對路徑和程序身份。讀取的是當刻磁碟上檔案，無法證明載入中的每個記憶體頁面與檔案相同。沒有讀取程序記憶體或執行目標檔案。
- 單檔上限 128 MiB。Windows 限本機固定或可移除磁碟上的一般檔案。拒絕 UNC、裝置路徑、替代資料流、重新解析點及離線佔位檔。檔案需可在不共用寫入及刪除的模式下開啟。YARA 和 SHA-256 使用同一份讀取內容，簽署驗證沿用同一檔案控制代碼。
- Windows 使用 [WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust) 的通用驗證原則，僅回傳 0 才顯示本機信任。未找到內嵌簽署的 PE 會再查首個符合的本機 SHA-256 目錄簽署。目錄成員摘要按 [Windows 的目錄 API](https://learn.microsoft.com/en-us/windows/win32/api/mscat/nf-mscat-cryptcatadmincalchashfromfilehandle2) 計算，與整個檔案的 SHA-256 分開處理。未涵蓋所有舊式目錄或每個多重簽署。
- [WINTRUST_DATA](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data) 設定 `WTD_CACHE_ONLY_URL_RETRIEVAL`、`WTD_REVOCATION_CHECK_NONE` 和 `WTD_REVOKE_NONE`。不主動連線下載憑證或查詢最新撤銷狀態。結果受本機信任庫、時間及快取影響。簽署者和簽發者是顯示名稱，非唯一身份。驗證失敗時即使能讀到名稱，也不能當成已核實的發行者。
- 本機信譽引擎不會向雲端提交雜湊、檔案、規則或行為。啟動 MCP 並選擇 `--details` 後，客戶端可讀取指定工作階段已儲存的雜湊及路徑。檔案信譽只反映本機資料及規則。沒有全網流行度或外部惡意檔案黑名單。

## YARA 範圍

採用 [Boreal](https://docs.rs/boreal/latest/boreal/) 1.4.1 的 YARA 相容語法，啟用 `object` 以支援 PE 檢查。不同引擎的模組及語法可能有差別。內置規則與自訂規則分開編譯，停用 `include`。只應載入自己信任和審閱過的規則。這是同一程序內的規則引擎，沒有額外隔離惡意或過度複雜的規則。

| 項目 | 行為 |
| --- | --- |
| 內置 3 條 | 無害測試標記、PE 首兩個區段為 UPX0 及 UPX1、短文字檔案三組腳本字串同時出現 |
| 自訂規則 | 一個 UTF-8 檔案，最多 64 KiB、1 至 64 條規則，至少一條公開規則。每條最多 64 個字串、16 個標籤，條件深度上限 32 |
| 掃描限制 | 每組設定 3 秒的引擎逾時，屬協作式檢查，並非整個操作的硬性時間限制。每個字串沿用引擎 1,000 次匹配上限，避免使用需精確計算大量重複匹配的規則 |
| 證據 | 每組規則記錄 SHA-256、規則數及編譯警告數。每個命中列出規則、標籤及最多 8 個示例位置，不保存命中字串內容或掃描檔案副本 |
| 失敗 | 無效規則會清楚報錯。GUI 載入失敗時保留之前成功編譯的規則。掃描逾時視為未完成，不會產生零命中的分析 |

## 覆核分數

分數只用於排序調查優先次序。未簽署、壓縮和位於下載目錄都有正常用途。已簽署程式亦可能有風險。整體分數為下列適用項目相加，最高 100。信譽評分與 [七條事件關聯規則](DETECTION.md) 各自計算。

| 訊號 | 加分 |
| --- | ---: |
| 輸入的預期 SHA-256 不符 | 85 |
| 簽署摘要不符 | 70 |
| 憑證遭撤銷或被明確拒絕信任 | 65 |
| 無法建立信任鏈、過期或簽署損壞 | 25 |
| PE 未簽署 / 無法驗證 | 12 / 5 |
| PE 位於 Downloads、Temp、Tmp 路徑 / 特定雙重副檔名 | 10 / 20 |
| 內置審查指標 / 自訂命中，每組最多一次 | 25 / 35 |
| 上次同一路徑的檔案雜湊有變 | 15 |
| 新特徵 / 5 秒峰值突增，行為合計最多 60 | 每項 10 / 25 |

同一簽署狀態只取一項。`assessment.score` 是檔案部分。具歷史背景的 `profile.score` 另加路徑及行為訊號。正常軟件更新也可能觸發路徑變更提示。

## 行為比較方法及限制

只使用同一個本機資料庫中，同 SHA-256、同收集模式、不同建立識別值、記錄 ID 較早且在本次開始前已結束的已確認樣本。最多取最近 30 份。較早活動在日後獲確認或被撤回時，重新查詢會重新比較。建立識別值跨開機可能重複，遇到相同識別值時保守排除。請勿混用不同電腦的資料庫。

- 一般模式只取指定程序在前後核實身份之間的網絡 ETW 事件。完整時間線取符合根程序 PID、建立識別值及名稱的非延遲事件。另計父 PID 和父建立識別值都符合的直接子程序名稱，子程序本身的寫入或連線不會當成根程序的活動。
- 統計成功的 TCP 連線、UDP 發送、DNS 查詢。完整時間線另計有路徑的檔案寫入、成功設定登錄值及直接啟動的子程序。連線以遠端 IP 和端口分組，49152 以上端口歸為 `dynamic`。DNS 轉小寫並去尾點。檔案按目錄、登錄按機碼、子程序按名稱比較。這些正規化可能合併不同行為。
- 比較每個類別最高的連續 5 秒事件數，區間包含開始但不含結束。門檻取「歷史最高峰」和「歷史峰值中位數 + max(5, 6 × 絕對偏差中位數)」兩者較高值。偶數份樣本採較高的中位次序值。超過才標示突增。新特徵是所有比較樣本中均沒有出現的值。最多列出 32 項異常，保留總數及代表事件序號。
- 少於 3 份樣本、時段過短、提前停止、目標退出、來源受限或特徵超限會清楚標示，避免將資料不足判作正常。最多 512 個不同特徵，每個連同類別上限 512 UTF-8 bytes。延遲、未歸屬或缺少可比較路徑的活動可能遺漏。
- 除以上收集限制外，有待覆核的事件告警、預期雜湊不符、簽署異常或 YARA 命中亦不接受學習。未簽署但經人工核實的本機工具可加入。確認前應細看所有異常及分數。基線樣本質素直接影響結果。

## 實測及重現

在原始碼根目錄完成 Release 建置。以下兩個 Windows 測試使用自建 Python 程序、localhost、IPv4 環回及隔離 SQLite。只檢查臨時資料副本，沒有執行被改動的檔案。桌面驗收另需 Python Playwright 和 WebView2。簽署案例預期 Windows 系統檔案及目前 Python 有可驗證的簽署，而開發版本 EXE 未簽署。

```powershell
python -B tests\reputation_windows.py target\release\sentineltrace.exe
python -B tests\desktop_reputation.py target\release\sentineltrace-desktop.exe
```

另見 [實測紀錄](VERIFICATION.md)、[桌面版指南](DESKTOP.md) 及 [歷史調查](HISTORY.md)。
