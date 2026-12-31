// Sentinel AV default YARA-style rules.
// Supported syntax: rule <name> { meta: ... strings: $a = "text" / $b = { hex ?? } condition: N of them }

rule PowerShell_Download_Cradle
{
    meta:
        severity = "High"
        description = "PowerShell download cradle (IEX + WebClient/Net.WebClient)"
    strings:
        $a = "IEX("
        $b = "Net.WebClient"
        $c = "DownloadString"
        $d = "FromBase64String"
    condition:
        2 of them
}

rule WScript_Shell_Run
{
    meta:
        severity = "Medium"
        description = "Script uses WScript.Shell.Run to launch a secondary process"
    strings:
        $a = "WScript.Shell"
        $b = "Run("
    condition:
        all of them
}

rule Embedded_Base64_PowerShell
{
    meta:
        severity = "High"
        description = "Encoded command switch used with PowerShell"
    strings:
        $a = "powershell"
        $b = "-EncodedCommand"
    condition:
        all of them
}

rule HTA_Markup_Shell
{
    meta:
        severity = "Medium"
        description = "HTML application invoking a shell object"
    strings:
        $a = "<script"
        $b = "ActiveXObject"
        $c = "shell.application"
    condition:
        all of them
}

rule UPX_Packed_Binary
{
    meta:
        severity = "Medium"
        description = "UPX packed PE (section name marker)"
    strings:
        $a = "UPX0"
        $b = "UPX1"
    condition:
        all of them
}
