/*
 * Reglas YARA incluidas en OpenGuard. Añade las tuyas en la carpeta "rules" del directorio de datos
 * (por ejemplo reglas de https://github.com/Yara-Rules/rules o https://github.com/Neo23x0/signature-base).
 * meta.score: puntos que suma la coincidencia (>=70 => malicioso).
 */

rule Webshell_Generic_PHP
{
    meta:
        description = "Webshell PHP genérica (ejecución de comandos desde la petición)"
        score = 75
    strings:
        $php = "<?php" nocase
        $e1 = /(system|shell_exec|passthru|exec|popen|proc_open|assert)\s*\(\s*(base64_decode\s*\()?\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $e2 = /eval\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(\s*\$_(GET|POST|REQUEST)/ nocase
    condition:
        $php and any of ($e*)
}

rule Miner_XMRig_Config
{
    meta:
        description = "Configuración o binario del criptominero XMRig"
        score = 70
    strings:
        $a = "stratum+tcp://" ascii wide
        $b = "\"donate-level\"" ascii
        $c = "xmrig" ascii wide nocase
        $d = "randomx" ascii nocase
    condition:
        $a and ($b or $c or $d)
}

rule Ransomware_Shadow_Delete
{
    meta:
        description = "Borra las instantáneas de volumen (comportamiento de ransomware)"
        score = 70
    strings:
        $a = "vssadmin delete shadows" ascii wide nocase
        $b = "vssadmin.exe delete shadows" ascii wide nocase
        $c = "shadowcopy delete" ascii wide nocase
        $d = "recoveryenabled no" ascii wide nocase
        $e = "wbadmin delete catalog" ascii wide nocase
    condition:
        2 of them or (uint16(0) == 0x5A4D and 1 of them)
}

rule Linux_Reverse_Shell_Script
{
    meta:
        description = "Script con shell inversa"
        score = 75
    strings:
        $a = /bash\s+-i\s*>&\s*\/dev\/tcp\/[0-9a-zA-Z.\-]+\/[0-9]+/
        $b = /\b(nc|ncat|netcat)\b.{0,40}\s-e\s*\/bin\/(ba)?sh/
        $c = /pty\.spawn\(["']\/bin\/(ba)?sh/
    condition:
        any of them
}

rule Credential_Stealer_Browser
{
    meta:
        description = "Robo de contraseñas de navegadores (Chrome/Edge/Firefox)"
        score = 60
    strings:
        $a = "\\Google\\Chrome\\User Data\\Default\\Login Data" ascii wide nocase
        $b = "\\Microsoft\\Edge\\User Data\\Default\\Login Data" ascii wide nocase
        $c = "logins.json" ascii wide
        $d = "key4.db" ascii wide
        $e = "encrypted_key" ascii wide
        $f = "CryptUnprotectData" ascii
        $g = "Local State" ascii wide
    condition:
        (($a or $b) and $e and $f and $g) or ($c and $d and ($a or $b))
}

rule Mimikatz_Strings
{
    meta:
        description = "Herramienta de robo de credenciales Mimikatz"
        score = 90
    strings:
        $a = "sekurlsa::logonpasswords" ascii wide nocase
        $b = "gentilkiwi" ascii wide
        $c = "mimikatz" ascii wide nocase
        $d = "lsadump::sam" ascii wide nocase
    condition:
        2 of them
}

rule Keylogger_Win_Generic
{
    meta:
        description = "Keylogger: captura de teclado con envío por red/correo"
        score = 55
    strings:
        $k1 = "GetAsyncKeyState" ascii
        $k2 = "SetWindowsHookExA" ascii
        $k3 = "SetWindowsHookExW" ascii
        $n1 = /api\.telegram\.org\/bot[0-9]{8,10}:/ ascii wide
        $n2 = /discord(app)?\.com\/api\/webhooks\/[0-9]{15,20}\// ascii wide
        $n3 = /smtp\.(gmail|yandex|mail|outlook|office365)\.(com|ru)/ ascii wide nocase
        $log1 = "[ENTER]" ascii wide nocase
        $log2 = "[BACKSPACE]" ascii wide nocase
        $log3 = "[CAPSLOCK]" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 1 of ($k*) and 1 of ($n*) and 1 of ($log*)
}

rule Discord_Telegram_Exfil_Stealer
{
    meta:
        description = "Stealer que exfiltra datos por webhooks de Discord o bots de Telegram"
        score = 60
    strings:
        $w1 = /discord(app)?\.com\/api\/webhooks\/[0-9]{15,20}\/[A-Za-z0-9_\-]{30,}/ ascii wide
        $w2 = /api\.telegram\.org\/bot[0-9]{8,10}:[A-Za-z0-9_\-]{30,}/ ascii wide
        $s1 = "Login Data" ascii wide
        $s2 = "Cookies" ascii wide
        $s3 = "wallet" ascii wide nocase
        $s4 = "tokens" ascii wide nocase
    condition:
        1 of ($w*) and 2 of ($s*)
}
