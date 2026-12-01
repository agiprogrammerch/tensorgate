rule MYTH_Windows_Injection_Indicators
{
    meta:
        description = "Heuristic indicator for PE files containing common process-injection API names"
        severity = "heuristic"
        source = "MYTH bundled heuristic"

    strings:
        $mz = { 4D 5A }
        $a = "VirtualAllocEx" ascii wide nocase
        $b = "WriteProcessMemory" ascii wide nocase
        $c = "CreateRemoteThread" ascii wide nocase
        $d = "NtWriteVirtualMemory" ascii wide nocase

    condition:
        $mz at 0 and 2 of ($a,$b,$c,$d)
}
