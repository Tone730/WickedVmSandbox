/*
 * sandbox-lab: Office/VBA macro red flags.
 *
 * These are the classic MacroRaptor-style auto-execute + suspicious-call
 * combinations seen in weaponized Office documents for years. Matches
 * require BOTH an auto-execute hook (Auto_Open, Workbook_Open, etc.) AND
 * a suspicious call in the same file, so a macro that merely has one or
 * the other doesn't fire the rule.
 *
 * These rules look at the file as-is -- they match on OLE-stored VBA
 * (XLS/DOC) and on raw-text .bas / .vbs; modern OOXML (XLSM/DOCM) stores
 * VBA compressed inside vbaProject.bin, which these rules can't see.
 * detection.py's olevba-aware path handles that one.
 */

rule MACRO_AUTOEXEC_AND_SHELL {
    meta:
        author = "sandbox-lab"
        description = "VBA auto-execute hook + Shell/WScript.Shell invocation"
        severity = "high"
    strings:
        $hook1 = "Auto_Open" ascii nocase
        $hook2 = "AutoOpen" ascii nocase
        $hook3 = "Workbook_Open" ascii nocase
        $hook4 = "Document_Open" ascii nocase
        $hook5 = "AutoExec" ascii nocase
        $call1 = "Shell(" ascii nocase
        $call2 = "Shell " ascii nocase
        $call3 = "WScript.Shell" ascii nocase
    condition:
        any of ($hook*) and any of ($call*)
}

rule MACRO_AUTOEXEC_AND_DOWNLOAD {
    meta:
        author = "sandbox-lab"
        description = "VBA auto-execute hook + URLDownloadToFile / XMLHTTP download"
        severity = "high"
    strings:
        $hook1 = "Auto_Open" ascii nocase
        $hook2 = "AutoOpen" ascii nocase
        $hook3 = "Workbook_Open" ascii nocase
        $hook4 = "Document_Open" ascii nocase
        $hook5 = "AutoExec" ascii nocase
        $dl1 = "URLDownloadToFile" ascii nocase
        $dl2 = "MSXML2.XMLHTTP" ascii nocase
        $dl3 = "WinHttp.WinHttpRequest" ascii nocase
        $dl4 = "ADODB.Stream" ascii nocase
    condition:
        any of ($hook*) and any of ($dl*)
}

rule MACRO_CREATEOBJECT_POWERSHELL {
    meta:
        author = "sandbox-lab"
        description = "VBA CreateObject() combined with powershell invocation"
        severity = "high"
    strings:
        $c = "CreateObject" ascii nocase
        $p1 = "powershell" ascii nocase
        $p2 = "pwsh.exe" ascii nocase
    condition:
        $c and any of ($p*)
}

rule MACRO_GETOBJECT_WINMGMTS_PROCESS {
    meta:
        author = "sandbox-lab"
        description = "VBA GetObject(winmgmts://) + Win32_Process.Create (WMI process spawn)"
        severity = "high"
    strings:
        $a = "winmgmts:" ascii nocase
        $b = "Win32_Process" ascii nocase
        $c = "Create" ascii
    condition:
        $a and $b and $c
}
