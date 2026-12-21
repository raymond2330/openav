/*
    OpenAV built-in YARA rules.

    Metadata used by OpenAV:
      threat_name  name shown to the user (default: the rule identifier)
      severity     low | medium | high | critical
                   high/critical => file is "malicious" (default action: quarantine)
                   low/medium    => file is "suspicious" (default action: report only)
      description  why the rule exists

    Guidelines (see rules/README.md): rules must be specific enough to never match
    common legitimate software. When in doubt use severity "medium".
    Note: rule files contain the patterns they detect, so OpenAV excludes its own
    rules/ folder from scans.
*/

rule EICAR_Test_File
{
    meta:
        threat_name = "EICAR-Test-File"
        severity = "high"
        description = "EICAR antivirus test file (harmless, used to test antivirus products)"
        author = "OpenAV contributors"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        // First 28 bytes of the test string, in hex so this file itself is not a test file.
        $start = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 }
        $name = "STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $start at 0 and $name and filesize <= 128
}

rule Ransom_Note_Generic
{
    meta:
        threat_name = "Ransom.Note.Generic"
        severity = "medium"
        description = "Text claiming files were encrypted, demanding cryptocurrency and pointing to Tor"
        author = "OpenAV contributors"
    strings:
        $claim1 = "your files have been encrypted" nocase ascii wide
        $claim2 = "all your files are encrypted" nocase ascii wide
        $claim3 = "your important files are encrypted" nocase ascii wide
        $pay1 = "bitcoin" nocase ascii wide
        $pay2 = "monero" nocase ascii wide
        $pay3 = "BTC wallet" nocase ascii wide
        $contact1 = ".onion" nocase ascii wide
        $contact2 = "tor browser" nocase ascii wide
        $decrypt = "decrypt" nocase ascii wide
    condition:
        filesize < 200KB
        and any of ($claim*)
        and any of ($pay*)
        and any of ($contact*)
        and $decrypt
}

rule Ransom_Shadow_Copy_Deletion
{
    meta:
        threat_name = "Ransom.ShadowCopyDeletion"
        severity = "medium"
        description = "Script or program that deletes Volume Shadow Copies / backup catalog, typical before ransomware encryption"
        author = "OpenAV contributors"
    strings:
        // Complete, non-interactive command lines. The tools' own help text
        // (e.g. vssadmin.exe.mui: "Delete Shadows ... [/All] ... [/Quiet]") must not match.
        $vss = /vssadmin(\.exe)?\s+delete\s+shadows\s+\/all\s+\/quiet/ nocase ascii wide
        $wmic = /wmic(\.exe)?\s+shadowcopy\s+delete/ nocase ascii wide
        $wbadmin = /wbadmin(\.exe)?\s+delete\s+catalog\s+-quiet/ nocase ascii wide
        $bcdedit = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/ nocase ascii wide
    condition:
        filesize < 20MB and any of them
}

rule PowerShell_Download_Execute
{
    meta:
        threat_name = "Downloader.PowerShell.Cradle"
        severity = "medium"
        description = "PowerShell that downloads content and immediately executes it in memory"
        author = "OpenAV contributors"
    strings:
        $dl1 = "DownloadString(" nocase ascii wide
        $dl2 = "DownloadData(" nocase ascii wide
        $dl3 = "Invoke-WebRequest" nocase ascii wide
        $dl4 = "Net.WebClient" nocase ascii wide
        $exec1 = "IEX" ascii wide
        $exec2 = "Invoke-Expression" nocase ascii wide
        $exec3 = "[Reflection.Assembly]::Load" nocase ascii wide
        $hidden1 = "-w hidden" nocase ascii wide
        $hidden2 = "-windowstyle hidden" nocase ascii wide
        $hidden3 = "-nop" nocase ascii wide
    condition:
        filesize < 5MB
        and any of ($dl*)
        and any of ($exec*)
        and any of ($hidden*)
}

rule Webshell_PHP_Eval_Request
{
    meta:
        threat_name = "Backdoor.PHP.Webshell"
        severity = "high"
        description = "PHP that evaluates code received directly from an HTTP request"
        author = "OpenAV contributors"
    strings:
        $php = "<?php" nocase
        $eval_request = /(eval|assert|system|passthru|shell_exec)\s*\(\s*(base64_decode\s*\(\s*)?\$_(POST|GET|REQUEST|COOKIE)\s*\[/ nocase
    condition:
        filesize < 2MB and $php and $eval_request
}

rule Shortcut_Hidden_PowerShell
{
    meta:
        threat_name = "Trojan.LNK.HiddenPowerShell"
        severity = "medium"
        description = "Windows shortcut (.lnk) that launches a hidden or encoded PowerShell command"
        author = "OpenAV contributors"
    strings:
        $powershell = "powershell" nocase wide ascii
        $arg1 = "-enc" nocase wide ascii
        $arg2 = "-encodedcommand" nocase wide ascii
        $arg3 = "-w hidden" nocase wide ascii
        $arg4 = "-windowstyle hidden" nocase wide ascii
        $arg5 = "frombase64string" nocase wide ascii
    condition:
        // LNK header: size 0x4C followed by the shell link CLSID
        uint32(0) == 0x0000004C
        and uint32(4) == 0x00021401
        and filesize < 1MB
        and $powershell
        and any of ($arg*)
}
