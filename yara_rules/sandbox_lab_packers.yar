/*
 * sandbox-lab: common packer section-name detection.
 *
 * Detects packed PE files by the section names they leave behind.
 * Packing by itself is not malicious -- plenty of legitimate installers
 * use UPX, ASPack, etc. But a packed sample that otherwise looks like
 * ordinary code is a reason to spin up a VM rather than trust static
 * triage alone. These patterns are public and have been in every
 * open-source packer-detection ruleset for a decade+.
 */

import "pe"

rule PACKER_UPX {
    meta:
        author = "sandbox-lab"
        description = "UPX packer sections (UPX0/UPX1/UPX2)"
        reference = "https://github.com/upx/upx"
        severity = "info"
    condition:
        for any section in pe.sections:
            (section.name == "UPX0" or section.name == "UPX1" or section.name == "UPX2")
}

rule PACKER_ASPACK {
    meta:
        author = "sandbox-lab"
        description = "ASPack packer sections (.aspack / .adata)"
        severity = "info"
    condition:
        for any section in pe.sections:
            (section.name == ".aspack" or section.name == ".adata")
}

rule PACKER_MPRESS {
    meta:
        author = "sandbox-lab"
        description = "MPRESS packer sections (.MPRESS1 / .MPRESS2)"
        severity = "info"
    condition:
        for any section in pe.sections:
            (section.name == ".MPRESS1" or section.name == ".MPRESS2")
}

rule PACKER_MEW {
    meta:
        author = "sandbox-lab"
        description = "MEW packer (zero-length-named section)"
        severity = "info"
    condition:
        for any section in pe.sections: (section.name == "MEW")
}

rule PACKER_PETITE {
    meta:
        author = "sandbox-lab"
        description = "PEtite packer section (.petite)"
        severity = "info"
    condition:
        for any section in pe.sections: (section.name == ".petite")
}

rule PACKER_FSG {
    meta:
        author = "sandbox-lab"
        description = "FSG (Fast Small Good) packer entry-point markers"
        severity = "info"
    strings:
        $fsg_marker = "FSG!"
    condition:
        $fsg_marker at pe.entry_point
}

rule PACKER_THEMIDA_WINLICENSE {
    meta:
        author = "sandbox-lab"
        description = "Themida / WinLicense protector sections"
        severity = "info"
    condition:
        for any section in pe.sections:
            (section.name == ".themida" or section.name == ".winlice")
}

rule PACKER_VMPROTECT {
    meta:
        author = "sandbox-lab"
        description = "VMProtect protector sections (.vmp0/.vmp1/.vmp2)"
        severity = "info"
    condition:
        for any section in pe.sections:
            (section.name == ".vmp0" or section.name == ".vmp1" or section.name == ".vmp2")
}
