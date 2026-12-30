// Optional, benign acceptance rule. Only examines the selected file.
rule Example_Local_Tag : demo local {
    strings:
        $id = "SENTINELTRACE-V07-HARMLESS-MARKER"
        $note = "inert fixture" nocase
    condition:
        filesize < 256 and $id at 0 and $note
}
