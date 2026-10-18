/*
   DFT bundled generic rules. These detect *indicators* (packers, techniques,
   suspicious capabilities), not malware families. A match is a reason to
   look closer, not a verdict.
*/
import "pe"
import "math"

rule DFT_EICAR_Test_File
{
    meta: description = "EICAR antivirus test string" severity = "info" author = "DFT"
    strings: $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition: $e
}

rule DFT_UPX_Packed
{
    meta: description = "UPX packer section names or signature" severity = "medium" author = "DFT"
    strings: $u1 = "UPX0" $u2 = "UPX1" $u3 = "UPX!"
    condition: (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and 2 of them
}

rule DFT_PE_Process_Injection_APIs
{
    meta: description = "Imports the classic remote process injection API triad" severity = "high" author = "DFT"
    condition: uint16(0) == 0x5A4D and
        (pe.imports(/kernel32\.dll/i, /VirtualAllocEx/) or pe.imports(/ntdll\.dll/i, /NtAllocateVirtualMemory/)) and
        (pe.imports(/kernel32\.dll/i, /WriteProcessMemory/) or pe.imports(/ntdll\.dll/i, /NtWriteVirtualMemory/)) and
        (pe.imports(/kernel32\.dll/i, /CreateRemoteThread/) or pe.imports(/ntdll\.dll/i, /NtCreateThreadEx/) or pe.imports(/ntdll\.dll/i, /RtlCreateUserThread/))
}

rule DFT_PE_High_Entropy_Section
{
    meta: description = "PE with an executable section of very high entropy (packed/encrypted code)" severity = "medium" author = "DFT"
    condition: uint16(0) == 0x5A4D and for any s in pe.sections : (
        (s.characteristics & pe.SECTION_MEM_EXECUTE) != 0 and s.raw_data_size > 1024 and
        math.entropy(s.raw_data_offset, s.raw_data_size) > 7.2)
}

rule DFT_PE_Writable_Executable_Section
{
    meta: description = "PE section that is both writable and executable" severity = "medium" author = "DFT"
    condition: uint16(0) == 0x5A4D and for any s in pe.sections : (
        (s.characteristics & pe.SECTION_MEM_EXECUTE) != 0 and (s.characteristics & pe.SECTION_MEM_WRITE) != 0)
}

rule DFT_Embedded_PE
{
    meta: description = "Additional PE header embedded after offset 0 (dropper/loader indicator)" severity = "medium" author = "DFT"
    strings: $dos = "This program cannot be run in DOS mode"
    condition: #dos > 1 or (uint16(0) != 0x5A4D and $dos)
}

rule DFT_Base64_PE
{
    meta: description = "Base64-encoded PE header" severity = "high" author = "DFT"
    strings: $b1 = "TVqQAAMAAAAEAAAA" $b2 = "TVpQAAIAAAAEAA8A" $b3 = "TVoAAAAAAAAAAAAA" $b4 = "TVqAAAEAAAAEABAA"
    condition: any of them
}

rule DFT_PowerShell_Suspicious
{
    meta: description = "PowerShell download/execute or obfuscation idioms" severity = "high" author = "DFT"
    strings:
        $a = "-EncodedCommand" nocase $b = "-enc " nocase $c = "IEX(" nocase $d = "Invoke-Expression" nocase
        $e = "DownloadString" nocase $f = "FromBase64String" nocase $g = "-w hidden" nocase $h = "Net.WebClient" nocase
        $i = "-nop " nocase $j = "bypass" nocase
    condition: 3 of them
}

rule DFT_Credential_Dumping_Strings
{
    meta: description = "Strings associated with credential dumping tooling" severity = "high" author = "DFT"
    strings:
        $a = "sekurlsa::logonpasswords" nocase $b = "lsadump::sam" nocase $c = "mimikatz" nocase
        $d = "privilege::debug" nocase $e = "\\SAM\\Domains\\Account" nocase $f = "MiniDumpWriteDump"
        $g = "lsass.exe" nocase
    condition: 2 of them
}

rule DFT_Ransom_Note_Keywords
{
    meta: description = "Ransom-note style language" severity = "medium" author = "DFT"
    strings:
        $a = "your files have been encrypted" nocase $b = "bitcoin" nocase $c = "decrypt" nocase
        $d = "private key" nocase $e = ".onion" nocase $f = "tor browser" nocase
    condition: 3 of them
}

rule DFT_Linux_Reverse_Shell
{
    meta: description = "Common reverse-shell one-liners" severity = "high" author = "DFT"
    strings:
        $a = "/dev/tcp/" $b = "bash -i" $c = "nc -e /bin/sh" $d = "mkfifo /tmp/" $e = "socket.socket(socket.AF_INET" $f = "0>&1"
    condition: 2 of them
}

rule DFT_Webshell_Generic
{
    meta: description = "Generic web shell constructs" severity = "high" author = "DFT"
    strings:
        $p1 = /eval\s*\(\s*(base64_decode|gzinflate|str_rot13)\s*\(/ nocase
        $p2 = /(system|passthru|shell_exec|exec)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $a1 = "Request.Item[" nocase $a2 = "ProcessStartInfo" nocase
    condition: any of ($p*) or all of ($a*)
}

rule DFT_Persistence_Run_Key
{
    meta: description = "References to Run/RunOnce persistence keys" severity = "low" author = "DFT"
    strings:
        $a = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase wide ascii
        $b = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" nocase wide ascii
    condition: any of them
}

rule DFT_Office_Macro_AutoExec
{
    meta: description = "VBA auto-execution entry points with shell/download capability" severity = "high" author = "DFT"
    strings:
        $auto1 = "AutoOpen" nocase $auto2 = "Document_Open" nocase $auto3 = "Workbook_Open" nocase
        $s1 = "Shell" nocase $s2 = "WScript.Shell" nocase $s3 = "powershell" nocase $s4 = "URLDownloadToFile" nocase
    condition: any of ($auto*) and any of ($s*)
}

rule DFT_PDF_Active_Content
{
    meta: description = "PDF with JavaScript / auto-actions / launch" severity = "medium" author = "DFT"
    strings: $js = "/JavaScript" $js2 = "/JS" $oa = "/OpenAction" $aa = "/AA" $l = "/Launch" $ef = "/EmbeddedFile"
    condition: uint32(0) == 0x46445025 and (($js or $js2) and ($oa or $aa) or $l or ($ef and ($js or $js2)))
}
