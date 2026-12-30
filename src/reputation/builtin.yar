import "pe"

rule ST_Test_Marker : lab {
    strings:
        $marker = "SENTINELTRACE-V07-HARMLESS-MARKER"
    condition:
        filesize < 256 and $marker at 0
}

// Packers can be used by legitimate software.
rule ST_PE_UPX_Sections : review packed {
    condition:
        pe.is_pe and pe.number_of_sections >= 2 and
        pe.sections[0].name == "UPX0" and pe.sections[1].name == "UPX1"
}

// Co-occurring script terms are a review hint only.
rule ST_Script_Combination : review script {
    strings:
        $a = "FromBase64String" ascii wide nocase
        $b = "Invoke-Expression" ascii wide nocase
        $c = "DownloadString" ascii wide nocase
    condition:
        filesize < 2MB and not (uint16(0) == 0x5a4d) and all of them
}
