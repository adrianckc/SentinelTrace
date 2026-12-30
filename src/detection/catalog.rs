//! ATT&CK references describe investigation hypotheses. A match never proves intent.
use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Rule {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub technique_id: &'static str,
    pub technique: &'static str,
    pub reference: &'static str,
    pub window_s: u32,
    pub condition: &'static str,
    pub benign: &'static str,
    pub review: &'static str,
}

pub const OFFICE: Rule = Rule {
    rule_id: "ST-001",
    title: "Office 啟動的命令解譯器連接網絡",
    technique_id: "T1059",
    technique: "Command and Scripting Interpreter",
    reference: "https://attack.mitre.org/techniques/T1059/",
    window_s: 90,
    condition: "已核對 Office 父程序，解譯器子程序啟動後成功建立非環回 TCP 連線。",
    benign: "企業範本、增益集或核准的文件自動化也可能啟動解譯器。",
    review: "核對文件來源、父子程序和目的地。沒有命令列，無法單憑事件判斷執行內容。",
};
pub const AUTORUN: Rule = Rule {
    rule_id: "ST-002",
    title: "登入自動啟動機碼被設定",
    technique_id: "T1547.001",
    technique: "Registry Run Keys / Startup Folder",
    reference: "https://attack.mitre.org/techniques/T1547/001/",
    window_s: 120,
    condition: "成功開啟同一 Run 或 RunOnce 機碼或寫入可執行檔案後，成功設定啟動值。",
    benign: "安裝、更新程式及用戶設定的登入項目均可更改啟動值。",
    review: "核對機碼、值名稱、程式簽署及變更紀錄。未收集值內容，不能斷言啟動值指向某個檔案。",
};
pub const REWRITE: Rule = Rule {
    rule_id: "ST-003",
    title: "多份文件寫入後密集要求改名",
    technique_id: "T1486",
    technique: "Data Encrypted for Impact",
    reference: "https://attack.mitre.org/techniques/T1486/",
    window_s: 15,
    condition: "同一程序在同一目錄內先寫入再要求重新命名至少 8 個不同的文件路徑。",
    benign: "批量轉檔、同步或備份軟件亦會集中改名。",
    review: "檢查變更是否獲授權，抽查文件可讀性及備份狀態。改名要求不能證明改名成功或檔案已被加密。",
};
pub const STAGE: Rule = Rule {
    rule_id: "ST-004",
    title: "讀取多份文件並寫入封存檔後連線",
    technique_id: "T1074.001",
    technique: "Local Data Staging",
    reference: "https://attack.mitre.org/techniques/T1074/001/",
    window_s: 90,
    condition: "同一程序讀取至少 6 個不同文件路徑，再寫入封存副檔名的檔案，隨後成功連接非環回 TCP 端點。",
    benign: "備份、匯出報告或上載附件可能出現相同行為。",
    review: "核對操作時間、文件清單及目的地。檔名及連線無法證明封存內容或檔案曾經外傳。",
};
pub const DNS: Rule = Rule {
    rule_id: "ST-005",
    title: "同一網域出現多個不同的長查詢標籤",
    technique_id: "T1071.004",
    technique: "DNS",
    reference: "https://attack.mitre.org/techniques/T1071/004/",
    window_s: 30,
    condition: "同一程序向同一後綴查詢至少 10 個不同首段，每段至少 32 個字元並有至少 8 種字元。",
    benign: "內容分發、追蹤代碼或裝置管理平台可使用動態子網域。",
    review: "檢查查詢來源及網域用途。DNS Client 事件可能來自快取，不能證明存在指令通道。",
};
pub const TRANSFER: Rule = Rule {
    rule_id: "ST-006",
    title: "解譯器或傳輸工具連線後寫入程式檔",
    technique_id: "T1105",
    technique: "Ingress Tool Transfer",
    reference: "https://attack.mitre.org/techniques/T1105/",
    window_s: 90,
    condition: "解譯器或傳輸工具成功建立非環回 TCP 連線，再向 Temp、Tmp 或 Downloads 目錄寫入可執行檔案或腳本。",
    benign: "套件管理、安裝程式及開發流程可下載或產生程式檔。",
    review: "查核來源、預期版本和檔案簽署。時間相近不能證明資料由該連線傳入。",
};
pub const HANDOFF: Rule = Rule {
    rule_id: "ST-007",
    title: "子程序讀取父程序新寫入的腳本後連線",
    technique_id: "T1059",
    technique: "Command and Scripting Interpreter",
    reference: "https://attack.mitre.org/techniques/T1059/",
    window_s: 90,
    condition: "父程序寫入腳本，之後啟動解譯器子程序。子程序讀取同一路徑並成功建立 TCP 連線。環回連線須另有子程序設定登錄值及 DNS 查詢。",
    benign: "測試框架、安裝精靈和開發工具可能產生臨時腳本並連接本機服務。",
    review: "查核父程序用途、腳本路徑、相關機碼與連線。讀取腳本本身不能證明已執行或具有惡意。",
};

pub const RULES: [Rule; 7] = [OFFICE, AUTORUN, REWRITE, STAGE, DNS, TRANSFER, HANDOFF];
