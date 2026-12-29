/*
 * GraphShield basic static PE indicator ruleset (evidence only — never a verdict).
 * Uses plain case-insensitive string literals and `all/any/N of them` conditions
 * so it parses identically in libyara or GraphShield's built-in Python evaluator.
 */

rule UPX_Packer_Marker {
    meta:
        description = "Contains UPX section or magic marker"
    strings:
        $a = "UPX0" nocase
        $b = "UPX1" nocase
        $c = "UPX!"
    condition:
        any of them
}

rule Process_Injection_APIs {
    meta:
        description = "References classic remote process injection APIs"
    strings:
        $a = "VirtualAlloc" nocase
        $b = "WriteProcessMemory" nocase
        $c = "CreateRemoteThread" nocase
    condition:
        3 of them
}

rule Nt_Injection_APIs {
    meta:
        description = "References native NT memory/thread injection APIs"
    strings:
        $a = "NtAllocateVirtualMemory" nocase
        $b = "NtWriteVirtualMemory" nocase
        $c = "NtCreateThreadEx" nocase
    condition:
        2 of them
}

rule Memory_RWX_Loader {
    meta:
        description = "References memory protection and dynamic loading APIs"
    strings:
        $a = "VirtualProtect" nocase
        $b = "RtlMoveMemory" nocase
        $c = "LoadLibraryA" nocase
    condition:
        3 of them
}

rule AntiDebug_Checks {
    meta:
        description = "References common anti-debugging APIs"
    strings:
        $a = "IsDebuggerPresent" nocase
        $b = "CheckRemoteDebuggerPresent" nocase
        $c = "NtQueryInformationProcess" nocase
    condition:
        2 of them
}

rule Registry_Persistence_RunKey {
    meta:
        description = "Contains Windows Run/RunOnce persistence registry path"
    strings:
        $a = "CurrentVersion\\Run" nocase
        $b = "CurrentVersion\\RunOnce" nocase
    condition:
        any of them
}

rule Hidden_PowerShell_Invocation {
    meta:
        description = "Contains encoded or hidden PowerShell invocation indicators"
    strings:
        $a = "powershell" nocase
        $b = "-EncodedCommand" nocase
        $c = "-enc " nocase
        $d = "-w hidden" nocase
    condition:
        2 of them
}

rule Credential_Store_Strings {
    meta:
        description = "References common credential storage paths or targets"
    strings:
        $a = "lsass.exe" nocase
        $b = "SAM\\Domains" nocase
        $c = "Login Data" nocase
        $d = "Chrome\\User Data" nocase
    condition:
        2 of them
}
