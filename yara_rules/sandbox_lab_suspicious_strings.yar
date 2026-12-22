/*
 * sandbox-lab: suspicious launch-stub detection.
 *
 * Looks for the dropper/loader command-line shapes that have shown up in
 * real-world malspam campaigns for years: encoded PowerShell, mshta +
 * URL, cmd /c + pipe/download, regsvr32 /i:http, and the base64-encoded
 * MZ header that staged payloads leave inside documents and scripts.
 *
 * A match is a reason to look closer, not a verdict. Red-team tools and
 * some sysadmin scripts legitimately use the same patterns.
 */

rule SUS_POWERSHELL_ENCODED_COMMAND {
    meta:
        author = "sandbox-lab"
        description = "PowerShell invoked with -enc / -EncodedCommand (hides the actual command)"
        severity = "medium"
    strings:
        $a = "powershell" nocase
        $b1 = " -enc " nocase
        $b2 = " -encodedcommand " nocase
        $b3 = " -ec " nocase
    condition:
        $a and any of ($b*)
}

rule SUS_POWERSHELL_DOWNLOAD_RUN {
    meta:
        author = "sandbox-lab"
        description = "PowerShell DownloadString/DownloadFile + IEX/Invoke-Expression"
        severity = "high"
    strings:
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $dl3 = "Net.WebClient" nocase
        $ex1 = "IEX(" nocase
        $ex2 = "Invoke-Expression" nocase
        $ex3 = "| iex" nocase
    condition:
        any of ($dl*) and any of ($ex*)
}

rule SUS_MSHTA_HTTP {
    meta:
        author = "sandbox-lab"
        description = "mshta.exe invoked against an http/https URL (common HTA loader)"
        severity = "high"
    strings:
        $m = "mshta" nocase
        $u1 = "http://" nocase
        $u2 = "https://" nocase
    condition:
        $m and any of ($u*)
}

rule SUS_REGSVR32_SQUIBLYDOO {
    meta:
        author = "sandbox-lab"
        description = "regsvr32 /s /u /i:http... pattern (a.k.a. Squiblydoo)"
        reference = "https://attack.mitre.org/techniques/T1218/010/"
        severity = "high"
    strings:
        $a = "regsvr32" nocase
        $b = "/i:http" nocase
    condition:
        $a and $b
}

rule SUS_RUNDLL32_JAVASCRIPT {
    meta:
        author = "sandbox-lab"
        description = "rundll32 driving javascript: handler (common LOLBAS loader)"
        reference = "https://lolbas-project.github.io/"
        severity = "high"
    strings:
        $a = "rundll32" nocase
        $b = "javascript:" nocase
    condition:
        $a and $b
}

rule SUS_CERTUTIL_DECODE_URLCACHE {
    meta:
        author = "sandbox-lab"
        description = "certutil.exe used to decode base64 or fetch via urlcache (living-off-the-land)"
        reference = "https://lolbas-project.github.io/lolbas/Binaries/Certutil/"
        severity = "medium"
    strings:
        $a = "certutil" nocase
        $b1 = "-urlcache" nocase
        $b2 = "-decode" nocase
        $b3 = "/urlcache" nocase
        $b4 = "/decode" nocase
    condition:
        $a and any of ($b*)
}

rule SUS_BASE64_ENCODED_MZ_HEADER {
    meta:
        author = "sandbox-lab"
        description = "Base64-encoded PE header (TVqQAA / TVpQA / TVoAA) embedded in a non-PE file"
        severity = "medium"
    strings:
        /*
         * MZ header bytes 4D 5A 90 00 encode to "TVqQAA" in base64.
         * Variants cover the common alignment offsets 0/1/2 that put the
         * MZ header on different base64 boundaries.
         */
        $b1 = "TVqQAA"
        $b2 = "TVpQAA"
        $b3 = "TVoAAA"
    condition:
        any of them
}

rule SUS_BITSADMIN_DOWNLOAD {
    meta:
        author = "sandbox-lab"
        description = "bitsadmin.exe used to transfer files (LOLBAS, common staging)"
        reference = "https://lolbas-project.github.io/lolbas/Binaries/Bitsadmin/"
        severity = "medium"
    strings:
        $a = "bitsadmin" nocase
        $b1 = "/transfer" nocase
        $b2 = "/addfile" nocase
    condition:
        $a and any of ($b*)
}

rule SUS_WSCRIPT_WITH_URL {
    meta:
        author = "sandbox-lab"
        description = "wscript/cscript invoked against an http URL (unusual for legitimate scripts)"
        severity = "medium"
    strings:
        $s1 = "wscript" nocase
        $s2 = "cscript" nocase
        $u1 = "http://" nocase
        $u2 = "https://" nocase
    condition:
        any of ($s*) and any of ($u*)
}
