# SentinelTrace 1.1.2 Security Patch · Windows x64

Unsigned Windows portable security patch. Download only from the official [v1.1.2 release page](https://github.com/adrianckc/SentinelTrace/releases/tag/v1.1.2). Verify the entire ZIP against the separately supplied SHA256SUMS-v1.1.2-portable.txt before extraction. Use a fresh folder. Keep your existing installation, Data and recovery keys separate. Return to the original folder for rollback. No automatic migration is required. Older demo screenshots and footage show prior builds.

## Dependency scope

- time 0.3.45 → 0.3.47 via cookie and Wry in the Windows dependency graph. See [RUSTSEC-2026-0009](https://rustsec.org/advisories/RUSTSEC-2026-0009.html). The affected RFC 2822 parsing path has not been demonstrated reachable from this application.
- field-offset 0.3.1 → 0.3.8 and memoffset 0.5.6 → 0.9.1 in the GTK resolution. See [RUSTSEC-2023-0045](https://rustsec.org/advisories/RUSTSEC-2023-0045.html). These crates are absent from the Windows and Linux CLI target trees.
- The [CycloneDX inventory](Notices/windows.cdx.json) covers Cargo components for Windows, including build dependencies. See [third-party notices](Notices/ThirdParty.txt) for native libraries. The machine's WebView2 runtime is separate.

## 驗證與回退

本版便攜修補程式未簽署，請保留 Windows 安全防護。只從官方 [v1.1.2 發佈頁](https://github.com/adrianckc/SentinelTrace/releases/tag/v1.1.2) 下載。先用 Get-FileHash 核對隨附清單，再完整解壓至新資料夾。保留舊目錄、Data 及復原金鑰。回退時關閉本版，再開原有程式。示例截圖及影片沿用舊版。修補不會更改資料庫格式或自動遷移資料。

2027-01-01 HKT. OSV-Scanner 2.8.1 and Cargo Audit 0.23.0 checked the locked dependencies offline after database refresh. No matches or unsound warnings in this snapshot. This does not cover every native dependency or certify a binary. The previously published v1.1.1 ZIP remains unchanged.

## Independent maintenance CI · 獨立維護驗收

The [v1.1.2 candidate CI](https://github.com/adrianckc/SentinelTrace/actions/runs/53292886776) at commit `15ef28aad3b80f09e31a911f86e08fda0a15d3bd` recorded 97 Windows tests passed, one privileged ETW test ignored, and 71 Linux CLI tests passed; strict Clippy and Windows formatting checks passed. Both unsigned x64 executables were built and independently verified after downloading the 46-entry artifact. The current release documentation is separate from that candidate receipt. The release-specific SHA-256 checksum and source receipt identify the exact distribution build. Do not interpret an ignored or historically tested capability as a new production, elevated capture, or signing certification.

候選版雙平台 CI 共通過 Windows 97 項、Linux CLI 71 項；一項需提升權限的 Windows ETW 測試未執行。候選便攜包 46 個內容項目及兩執行檔已下載核對；正式包須另核其發佈專用 SHA-256 校驗及來源收據。沒有聲稱生產環境驗收、即時提升權限擷取或已簽署。

---

## Archived checks for previous versions only · 以下舊版記錄及雜湊值不適用於本版

## SentinelTrace v1.1.1 · English / 繁中

2026-12-31 HKT · Windows x64 · Rust MSVC release build · WebView2

| Executable / 程式 | Bytes | SHA-256 |
| --- | ---: | --- |
| sentineltrace-desktop.exe | 14,328,832 | 2D1EFFC5DEC996F4603B2AD57F8EA3BD09CC4DBE72BA1BF8FF57F30DB5835A65 |
| sentineltrace.exe | 12,360,704 | 1005BF095D6C28A757ABCF19A8E186AF60399496B30FC2E81442A97468D55153 |

- **Build** · 97 tests passed, 0 failed. One Windows network ETW test remained ignored. No elevated capture was run.
- **Languages** · Checked 1,114 distinct static UI labels, both CLI help variants and the ten main desktop views. Switched languages in ST-007 at event 63, compared all original event records and verified the six references and return navigation.
- **Desktop** · Tested the bundled example, evidence export, replay, filters, keyboard controls, accessibility names, forced colors and 28 grid alignment comparisons. The bilingual desktop checks used 1376 × 878 and 917 × 585 WebView2 viewports.
- **Offline** · Checked both report languages, PDF rendering and the standalone timeline viewer, including browser widths of 360, 390 and 1280 pixels. No physical phone test.

本次使用隔離的桌面設定及示例資料。已核對雙語切換、原始記錄、證據匯出、重播、離線報告和表格對齊。未進行需要提升權限的即時擷取，亦未逐一測試所有外部整合或系統錯誤。兩個 Windows 執行檔均未簽署。部分未改動的功能截圖沿用舊版。

## v1.1.0 歷史驗證

2026-12-30 香港時間。Windows x64 本機 Release，使用隔離 WebView2 設定及內置示例。兩個 EXE 均未簽署。

| 程式 | bytes | SHA-256 |
| --- | ---: | --- |
| sentineltrace-desktop.exe | 14,084,608 | 9B2D805D564994B3B1AB63B41D0E34254BAB0F096A3CF7B57A5066046B9A42ED |
| sentineltrace.exe | 12,264,960 | 2AEE636614FAA8A326B2F95E26583930251CF6CADA68346126739FBEDD2D9A3C |

- Release 測試共 97 項通過、0 失敗。原本標記忽略的 Windows 網絡 ETW 測試 1 項未執行。今次不需升權擷取。
- tests/desktop_layout.py 在兩個表格、7 個寬度及左、右捲動位置共作 28 組比較。表頭與可見資料列最大水平偏差 0 CSS px。短視窗 900 × 600 及 1280 × 650 首三項示例告警完整顯示。另在 1376 × 878 核對闊版。0、1、3 項待覆核為記憶體顯示測試，未更改示例。告警 ST-007 匯出六個序號與畫面相符。
- tests/desktop_ui.py 及 tests/desktop_filter.js 通過，涵蓋分類、時間、程序樹、告警、證據、鍵盤、無效條件、空資料、匯入及復原。tests/history.py 和 tests/protection.py 通過本機非即時模式檢查。
- tests/report_view.py 在離線瀏覽器核對範例、鍵盤章節跳轉、返回目錄、覆蓋受限的合成基本記錄、列印 PDF 及不可信文字。沒有測試實體手機、讀屏器、其他 Windows 縮放比例或 Linux。
- 預覽圖中與本次改動無關的功能沿用早前版本示例。下列舊版驗證結果只適用於當時檔案。

## v1.0.0 歷史驗證


2026-12-30 香港時間。測試環境為 Windows 11 x64 10.0.26300、WebView2 159.0.4402.78、Rust 1.101.0 MSVC、SQLCipher 4.22.0 Community、SQLite 3.55.0、Python 3.14、MCP Python SDK 1.27.2、Playwright 1.60.0 及 Scapy 2.8.0。兩個 Windows EXE 均未簽署。解壓後可用 `Get-FileHash -Algorithm SHA256 .\*.exe` 核對本次受測檔案。

| 程式 | bytes | SHA-256 |
| --- | ---: | --- |
| `sentineltrace-desktop.exe` | 14,085,120 | `8EA645BEEC707572804D130CBE6AE3872F0FF61C29F11AF4E333C29926FEAF9D` |
| `sentineltrace.exe` | 12,259,840 | `2000F82F1EB29CBC69FDDAE13B8C10834DEC1984858048B438FE8B634A2A30D1` |

[資料保護及復原](PROTECTION.md)　·　[整合指南](INTEGRATIONS.md)　·　[資料保護畫面](Preview/Protection.png)

## 資料庫及復原

- 用 Windows Release 在全新目錄建立密碼保護的歷史庫、匯入、關閉、重開、驗證及回放。以標準 SQLite、缺少密碼及錯誤密碼嘗試讀取均失敗。測試過錯誤檔案類型、內容損壞、額外資料表、現存目的檔及殘留日誌，沒有覆蓋原件或靜默建立明文庫。
- CLI 另以繁體字、符號及尾端空格測試私密標準輸入、`@portable` 和 `@vault`。保留空格可重開，刪去尾端空格則不能解鎖。三個 CLI 同時建立同名加密庫，只有一個程序成功。其餘未覆蓋原件，現場沒有遺留暫存副本。
- 先核對 v0.6.0 至 v0.9.0 四個原版 CLI 的發行雜湊，再分別建立三個示例工作階段。每一版轉換後的工作階段、告警、DNS 關聯、39 筆配對、情報搜尋及匯出的 PCAPNG 均與預期相符。來源庫及唯讀查詢前後的檔案雜湊不變。另一組 v0.9 四個工作階段含一份實際程序分析，也通過核對。
- 在桌面程式建立加密歷史庫並儲存示例，另製獨立加密備份。在空白目錄測試錯誤密碼，再用正確密碼復原及核對兩個工作階段。原備份仍可用。另測試轉換舊明文庫，重開會優先選擇已上鎖的加密庫。
- 設定備份測試涵蓋不同密碼、錯誤密碼、損壞檔案、預覽、確認、復原上一次偏好及重新開啟。修正關閉核對視窗時未完全清除預覽的問題後，逐一測試「取消」、Esc 和右上角關閉。三者均已清除桌面及原生程式的預覽，設定未變。只還原偏好沒有啟用之前配置的本機 Webhook。勾選後可連同 IOC、Sigma、YARA 和誤報例外還原。過期例外沒有壓下告警。重開後仍保留已儲存的偏好，沒有自動載入規則。測試目錄未找到所用測試密碼及 Webhook 憑證明文。
- 容量測試使用合成資料。第一組有 149,994 項事件，配合 1,000 項 IOC、32 條 Sigma 得到 9,801 次命中。第二組有 49,998 筆封包配對。兩組均完成加密轉換、建立加密快照、重開、完整性及前後頁結果核對。50,001 行超限及資料庫鎖定失敗時沒有半個工作階段。解除鎖定後可重試。

## 本機監察、Codex 及限時分享

- 普通權限實際啟動測試程序與 IPv4／IPv6 環回連線。短連線測試的快照沒有捕捉到 ESTABLISHED，網絡 ETW 捕捉到 10/10 次 TCP 連線及 2/2 次 UDP 傳送。另一組 WebView2 實測收集六秒，捕捉 4 次 TCP 連線及 UDP，連同一個程序分析自動封存至加密庫。關閉後以 `@vault` 解鎖及回放，CLI 驗證兩個工作階段及一份程序分析。
- 在本機核對 Codex 的 `sentineltrace` 登記，`codex.exe` 和 `codex.cmd` 均顯示已啟用，指向同一個 `--mcp --desktop` 程序。登記前備份設定並核對其他登記不變。本機設定檔和備份不在發行包內。另用實際登記的兩個 EXE 指向臨時加密示例庫。讓 Codex 先啟動，再開桌面和解鎖，授權前仍是空清單。分享 S1 後取得三項告警和 ST-007 證據，上鎖及關窗後均不能再讀取。
- 將實際登記的該一節載入隔離的 Codex app-server，透過其 MCP 工具呼叫介面測試全部七個唯讀工具。未分享時讀不到私人記錄。明確選用示例可讀取三個工作階段、三項告警、ST-007 證據、39 筆配對及 59 次情報命中。Python MCP 用戶端另通過 10/10 題固定驗收。沒有把記錄送交模型。
- 實際 Codex 程序連接臨時便攜副本。授權示例 S1 時只可讀取該工作階段，選擇附帶情報後有五次命中。另一組只授權現場 S2，核對 PID 和分析摘要，S1 被拒絕。未獲准的文字搜尋及跨範圍要求失敗。撤銷或上鎖後，同一連線隨即失去讀取權，上鎖亦清除 Webhook 連接。
- 同時啟動兩個隔離的 Codex app-server，分別指向兩份內容相同而路徑不同的便攜版。甲的視窗分享 S1 後，只有甲的客戶端可見該階段。乙仍然可以明確查詢示例，但看不到甲的分享。停止分享後兩邊都讀不到 S1。
- 使用實際 15 分鐘期限，沒有縮短計時。測試期間另暫停 WebView2 頁面，讓原生計時器獨立運作。兩個情境在第 890 秒抽查仍可讀取已授權工作階段，第 902 秒抽查均已沒有授權。到期後本機歷史庫仍保持解鎖。限時分享控制之後的讀取，不能收回客戶端已取得的結果。

## 便攜及回歸驗證

- 使用獨立清單核對 42 個便攜檔案和 180 個原始碼檔案。兩個壓縮包都不含工作歷史庫、瀏覽器設定檔、實測日誌及客戶端設定。
- 從不同工作目錄啟動便攜副本。實際建立程式旁的 `Data\WebView2`，只顯示示例時不建歷史庫。關閉後將目錄移至含空格及繁體字的新路徑，重開並驗證資料、偏好、產生的 MCP 路徑及上鎖狀態。測試 `--portable check` 實際寫入、讀回及移除探測檔案。
- 桌面檢查包括總覽、篩選、告警證據、情報、封包、歷史、程序信譽、整合設定及收集中關窗。檢查 900、1,140 和 1,376 像素寬畫面。修正切換整合頁時選取情報包按鈕未重新啟用的問題後，重跑整合及關窗測試通過。
- Scapy 獨立檢查 39 個示例封包，核對 TCP、UDP、DNS 及逐位元組回放。離線 HTML 報告測試包含 360 至 1,440 像素畫面、PDF 輸出、交叉引用及外部請求檢查。Webhook 只使用本機接收器，覆蓋 HMAC、202、307、503、逾時、無效憑證、不跟隨重新導向、不自動重試及通知失敗後保留封存。
- Rust Release 正常執行 97 項測試，另行執行預設略過的本機網絡 ETW 測試一項，合共 98 項通過。格式、Clippy 及 JavaScript 語法和篩選器測試通過。另在獨立目錄離線重建並逐段比對兩個 PE，程式碼段 `.text` 均相同。完整 EXE 的差異位於連結及偵錯時間、RSDS 識別碼及 OpenSSL 編譯時間。重建後整檔雜湊會不同。

## 重做關鍵測試

請在原始碼根目錄操作，先參閱 [建置說明](README.md) 及 [桌面測試](DESKTOP.md)。需要 Windows 開發工具、Perl、Python 測試套件及 WebView2。應先關閉不需要的測試視窗。以下測試使用臨時資料庫、隨機測試密碼和本機測試程序，不需要交出個人密碼。

```powershell
.\Build-Release.ps1 -Test
$cli = (Resolve-Path .\target\release\sentineltrace.exe).Path
$gui = (Resolve-Path .\target\release\sentineltrace-desktop.exe).Path
$codex = (Get-Command codex.exe).Source
python -B tests\protection.py $cli --live
python -B tests\protection_limits.py $cli
python -B tests\codex_mcp.py $codex $cli
python -B tests\desktop_protection.py $gui --codex $codex
python -B tests\desktop_secure_live.py $gui --codex $codex
python -B tests\desktop_expiry.py $gui
python -B tests\desktop_expiry.py $gui --suspend-ui
```

有完整舊版及對應 SHA256SUMS 時，可另用 `python -B tests\upgrade_matrix.py $cli --releases .\dist`。每次到期測試需時約 15 分鐘。正常畫面測試亦會在分享開始約 25 秒後取消設定還原，檢查剩餘時間有否被重設。`--suspend-ui` 只暫停該次測試的 WebView2 頁面，檢查原生限時控制。測試實際登記時要將 `tests\codex_mcp.py` 的程式路徑改為已登記的 CLI 並加上 `--installed`。

## 範圍

本次在同一部 Windows 電腦的獨立本機目錄測試，未使用真實 USB、第二部電腦或外部 Webhook 服務。未重做需要 UAC 的核心檔案、登錄及原始封包擷取。Linux 僅檢查交叉編譯相容性，未測試 Linux 桌面或加密庫。沒有進行密碼學審計、記憶體取證或正式程式碼簽署。匯出檔、舊明文庫、選擇儲存的非機密偏好和系統快取要分開保護。
