{
    meta:
        description = "Zeus artifacts observed in zeus.vmem (sdra64 / lowsec)"
        author = "Mohamed"
        date = "2026-12-02"
        project = "SOC Diploma Project"
    strings:
        $s1 = "sdra64.exe" ascii wide nocase
        $s2 = "lowsec" ascii wide nocase
        $s3 = "local.ds" ascii wide nocase
        $s4 = "user.ds" ascii wide nocase
        $s5 = "userinit.exe,C:\\WINDOWS\\system32\\sdra64.exe" ascii wide nocase
    condition:
        3 of ($s1, $s2, $s3, $s4) or $s5
}
