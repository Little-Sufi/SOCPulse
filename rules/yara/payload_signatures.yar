rule Suspicious_PowerShell_Encoded_Loader
{
    meta:
        description = "Detects obfuscated or encoded PowerShell stager flags"
        severity = "Critical"
        mitre = "T1059.001"
    strings:
        $a = "-EncodedCommand" nocase
        $b = "-W Hidden" nocase
        $c = "DownloadString" nocase
    condition:
        any of them
}

rule Reverse_Shell_Or_Remote_Pipe
{
    meta:
        description = "Detects curl/wget pipe-to-shell or /dev/tcp reverse shell patterns"
        severity = "Critical"
        mitre = "T1059.004"
    strings:
        $a = "| bash" nocase
        $b = "| sh" nocase
        $c = "/dev/tcp/" nocase
        $d = "nc -e" nocase
    condition:
        any of them
}
