rule MYTH_PowerShell_Download_Indicators
{
    meta:
        description = "Heuristic indicator for common PowerShell download/execute patterns"
        severity = "heuristic"
        source = "MYTH bundled heuristic"

    strings:
        $a = "DownloadString" ascii wide nocase
        $b = "Invoke-Expression" ascii wide nocase
        $c = "FromBase64String" ascii wide nocase
        $d = " -enc " ascii wide nocase
        $e = "IEX(" ascii wide nocase

    condition:
        2 of ($a,$b,$c,$d,$e)
}
