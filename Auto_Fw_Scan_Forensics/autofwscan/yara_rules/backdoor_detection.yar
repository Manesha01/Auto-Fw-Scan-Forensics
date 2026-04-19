
rule Hardcoded_Credentials
{
    meta:
        description = "Detects hardcoded credentials in firmware"
        severity = "high"
    
    strings:
        $cred1 = /root:[^:*]{1,50}:[0-9]/ nocase
        $cred2 = /admin:[^:*]{1,50}:[0-9]/ nocase
        $cred3 = /(password|passwd)\s*=\s*["'][^"']{4,50}["']/ nocase
        $cred4 = "default_password" ascii nocase
        $cred5 = "hardcoded" ascii nocase
    
    condition:
        any of them
}

rule Suspicious_Network_Backdoor
{
    meta:
        description = "Detects suspicious network backdoor patterns"
        severity = "high"
    
    strings:
        $net1 = "nc -e" ascii
        $net2 = "nc -l" ascii
        $net3 = "netcat -e" ascii
        $net4 = /bind\s*\(\s*[^)]*\s*4444/ ascii
        $net5 = /connect\s*\(\s*[^)]*\s*(4444|1337|31337)/ ascii
        $net6 = "reverse shell" ascii nocase
        $net7 = "bind shell" ascii nocase
    
    condition:
        any of them
}

rule Suspicious_Code_Execution
{
    meta:
        description = "Detects suspicious code execution patterns"
        severity = "medium"
    
    strings:
        $exec1 = /system\s*\(\s*["'][^"']*\$/ ascii
        $exec2 = /eval\s*\(\s*\$_/ ascii
        $exec3 = /exec\s*\(\s*\$_/ ascii
        $exec4 = "subprocess.call" ascii
        $exec5 = "os.system" ascii
    
    condition:
        any of them
}

rule Known_Backdoor_Indicators
{
    meta:
        description = "Known backdoor identifiers and signatures"
        severity = "critical"
    
    strings:
        $bd1 = "backdoor" ascii nocase fullword
        $bd2 = "rootkit" ascii nocase fullword
        $bd3 = "trojan" ascii nocase fullword
        $bd4 = "c2_server" ascii nocase
        $bd5 = "reverse_tcp" ascii nocase
        $bd6 = "meterpreter" ascii nocase
    
    condition:
        any of them
}

rule Suspicious_Persistence
{
    meta:
        description = "Detects persistence mechanisms"
        severity = "medium"
    
    strings:
        $p1 = "/etc/rc.local" ascii
        $p2 = "crontab -" ascii
        $p3 = "/etc/init.d" ascii
        $hidden = /\/\.[a-z]{1,10}$/ ascii
    
    condition:
        ($p1 or $p2 or $p3) and $hidden
}
