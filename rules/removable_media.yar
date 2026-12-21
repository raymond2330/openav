/*
    OpenAV rules for malware that spreads through USB drives.

    Windows has not run programs from autorun.inf on USB flash drives since Windows 7, so
    today's USB worms trick the user instead: they hide the real folders and leave
    shortcuts with the same names that start a script, then open the real folder so
    nothing looks wrong. These rules catch the files involved. OpenAV's USB protection also
    checks the drive layout itself (hidden folder + same-name shortcut), see
    src/scanner/usb_guard.rs.

    Severities are "medium" (suspicious, reported but not quarantined by default) because
    a few legitimate drives and installer discs use similar files.
*/

rule Autorun_Inf_Launcher
{
    meta:
        threat_name = "Worm.AutorunInf.Launcher"
        severity = "medium"
        description = "autorun.inf that starts a program or script, a classic USB worm file (installer CDs also use it)"
        author = "OpenAV contributors"
    strings:
        $section = "[autorun]" nocase
        $open = /(^|\n)\s*(open|shellexecute)\s*=\s*[^\r\n]*\.(exe|com|scr|pif|bat|cmd|vbs|vbe|js|jse|wsf)/ nocase
        $verb = /(^|\n)\s*shell\\[^\r\n\\]+\\command\s*=\s*[^\r\n]*\.(exe|com|scr|pif|bat|cmd|vbs|vbe|js|jse|wsf)/ nocase
    condition:
        filesize < 64KB and $section and ($open or $verb)
}

rule Shortcut_Script_Launcher
{
    meta:
        threat_name = "Worm.LNK.ScriptLauncher"
        severity = "medium"
        description = "Windows shortcut (.lnk) that starts a script through wscript/cscript/mshta, or chains commands with cmd /c start, the way USB shortcut worms do"
        author = "OpenAV contributors"
    strings:
        $wscript = "wscript" nocase wide ascii
        $cscript = "cscript" nocase wide ascii
        $mshta = "mshta" nocase wide ascii
        $cmd = "cmd.exe" nocase wide ascii
        $comspec = "%comspec%" nocase wide ascii
        $start = "start " nocase wide ascii
        $explorer = "explorer" nocase wide ascii
        $script1 = ".vbs" nocase wide ascii
        $script2 = ".vbe" nocase wide ascii
        $script3 = ".jse" nocase wide ascii
        $script4 = ".wsf" nocase wide ascii
        $script5 = ".js " nocase wide ascii
        $script6 = ".js\"" nocase wide ascii
    condition:
        // LNK header: size 0x4C followed by the shell link CLSID
        uint32(0) == 0x0000004C
        and uint32(4) == 0x00021401
        and filesize < 1MB
        and (
            (($wscript or $cscript or $mshta) and any of ($script*))
            or (($cmd or $comspec) and $start and ($explorer or any of ($script*)))
        )
}
