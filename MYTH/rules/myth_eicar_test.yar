rule MYTH_EICAR_TEST
{
    meta:
        description = "Benign EICAR antivirus test marker for validating MYTH/YARA operation"
        severity = "test"
        source = "MYTH bundled test rule"

    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $eicar
}
