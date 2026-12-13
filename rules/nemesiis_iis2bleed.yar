/*
    NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705): file-at-rest IOC rules
    ---------------------------------------------------------------------------------
    Derived from the indicators in github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit
    (Apache-2.0), rebuilt for scanning the files inside a backup restore point
    (Veeam Secure Restore / Scan Backup).

    Design constraints:
      * Content-only. No external variables (filename/filepath) and no modules, because the
        scanning host may not supply them. Every rule anchors on file-type context
        (IIS log header, EVTX magic, MZ, ASP.NET directive, dump header) so marker strings
        alone, e.g. a WinSxS manifest naming aspnet_webadmin, do not fire.
      * Every regex has a literal atom of 4+ bytes so whole-volume scans stay cheap.
      * Tiers in meta.confidence: high = an exploit artifact that has no legitimate reason
        to exist; medium = attempt or likely post-exploitation; low/posture = hunting or
        exposure, not compromise. Ship high+medium for default scans.

    Validation (December 2026): tested against a compromised IIS 10 / .NET Framework 4.7.2
    server. The IIS log, EVTX and web shell rules fired on real artifacts. Changes from
    the original ruleset, driven by the recovered web shells:
      * IIS_ASPX_Webshell_Exec_With_Request_Input: added $ex8 ("cmd /c") and $in9
        (Request("...")), which the real s.aspx used and the original rule missed.
      * Added NEMESIIS_ASPX_Encrypted_Assembly_Loader for the vnrr0x.aspx loader.
    Update (13 December 2026): a Veeam backup scan of the server's restore points fired the
    IIS log, EVTX, web shell and loader rules on real artifacts, and validated
    NEMESIIS_ASPNET_Compiled_WinSxS_Target (33 App_Web_default.aspx.*.dll files). Added NEMESIIS_IISLog_TraceId_Payload_Variant
    for the X-Trace-Id payload seen after patching.
    Update (14 December 2026): added NEMESIIS_IISLog_Exec_Or_Loader_Payload for requests
    whose injected code runs a command or downloads and loads an assembly, including the
    random-case loader requests first seen on 13 December. Updated the TraceId rule note.
    Follow-up: https://benyoung.blog/blog/nemesiis-after-the-patch/
    Write-up: https://benyoung.blog/blog/nemesiis-legacy-iis-server-compromise/
*/

private rule IIS_W3C_Log
{
    strings:
        $sw1 = "#Software: Microsoft Internet Information Services" ascii
        $sw2 = "#Software: Microsoft HTTP API" ascii
        $fld = "#Fields:" ascii
    condition:
        ($sw1 in (0..512) or $sw2 in (0..512)) and $fld
}

/* ----------------------------------------------------------------------------------- */
/* NemesIIS: IIS access logs (a request reached the server, success unknown)            */
/* ----------------------------------------------------------------------------------- */

rule NEMESIIS_IISLog_WinSxS_WebAdmin_Target
{
    meta:
        description = "IIS log contains a request for the WinSxS aspnet_webadmin default.aspx, the NemesIIS codegen target"
        cve = "CVE-2026-142748"
        confidence = "high"
        artifact = "C:\\inetpub\\logs\\LogFiles\\W3SVC*\\u_ex*.log"
        note = "Exploitation attempt reached IIS. HTTP status does NOT indicate success. Correlate with host artifacts."
    strings:
        // cs-uri-stem cannot contain a space in W3C logs, so [^ ] keeps the match inside the path
        $req = /\x20(GET|POST|HEAD)\x20\/[^\x20\r\n]{0,2048}WinSxS[^\x20\r\n]{0,512}aspnet_webadmin/ nocase
    condition:
        IIS_W3C_Log and $req
}

rule NEMESIIS_IISLog_Unicode_Quote_Breakout
{
    meta:
        description = "IIS log has a request path containing curly quotes / U+2028 / fullwidth quote, the NemesIIS VB.NET breakout characters"
        cve = "CVE-2026-142748"
        confidence = "high"
        artifact = "IIS W3C access logs"
        note = "Matches raw UTF-8 (IIS logs decoded stems with logInUTF8) and %-encoded or %u forms. Path only, so smart quotes in a referer or query string do not fire."
    strings:
        $enc = /\x20(GET|POST|HEAD)\x20\/[^\x20\r\n?]{0,4096}(%E2%80%9[CD]|%E2%80%A8|%u201[CD]|%u2028|%uFF02)/ nocase
        $raw = /\x20(GET|POST|HEAD)\x20\/[^\x20\r\n?]{0,4096}(\xE2\x80[\x9C\x9D\xA8]|\xEF\xBC\x82)/
    condition:
        IIS_W3C_Log and ($enc or $raw)
}

rule NEMESIIS_IISLog_Traversal_Gadgets
{
    meta:
        description = "IIS log has the NemesIIS traversal gadgets: three-dot segments combined with a cookieless token or backslash traversal"
        cve = "CVE-2026-142748"
        confidence = "medium"
        artifact = "IIS W3C access logs"
        note = "Each gadget alone is noisy (scanners). Requires two in one request path."
    strings:
        $cookie_3dot = /\x20GET\x20\/\([XSFACD]\([^)\x20]{0,64}\)\)\/[^\x20\r\n]{0,1024}\/\.\.\.+\// nocase
        $3dot_bslash = /\x20GET\x20\/[^\x20\r\n]{0,2048}\/\.\.\.+\/[^\x20\r\n]{0,2048}(\.\.\?\\|\\\.\.\\|\.\.\?%5c|%5c\.\.%5c)/ nocase
    condition:
        IIS_W3C_Log and any of them
}

rule NEMESIIS_IISLog_TraceId_Payload_Variant
{
    meta:
        description = "IIS log contains the post-patch NemesIIS payload variant: AddHeader('X-Trace-Id', Math.Pow(999,2)+nonce) instead of the original X-Marker header"
        cve = "CVE-2026-142748"
        confidence = "high"
        artifact = "IIS W3C access logs"
        note = "First seen 10 Dec 2026 in three sweeps that all missed (404). The dominant payload after patching: 61% of exploit requests on 12 Dec 2026 and 71% on 13 Dec, from 12 source IPs, all blocked. Distinct marker (Math.Pow(999,2) = 998001) and RCE-verification header (X-Trace-Id) vs the original X-Marker campaign. The number in Math.Pow may rotate."
    strings:
        $pow = /Math\.Pow\([0-9]{1,6},[ ]?2\)/ nocase
        $tid = "X-Trace-Id" ascii nocase
        $add = "AddHeader" ascii nocase
    condition:
        IIS_W3C_Log and $pow and ($tid or $add)
}

rule NEMESIIS_IISLog_Exec_Or_Loader_Payload
{
    meta:
        description = "IIS log has a NemesIIS request whose injected code runs a command or downloads and loads a .NET assembly, rather than only setting a marker to confirm execution"
        cve = "CVE-2026-142748"
        confidence = "high"
        artifact = "IIS W3C access logs"
        note = "The command or download URL is supplied in a request header (often a random name per run), so the log line carries the primitive but not the command. Seen 9 to 13 Dec 2026, including random-case variants on 13 Dec. A hit is an attempt; correlate the status and host artifacts. Any 200 on one of these lines means hands-on code execution."
    strings:
        $exec = /\x20(GET|POST|HEAD)\x20\/[^\x20\r\n]{0,512}Shared\+Sub\+New[^\x20\r\n]{0,2048}(WScript\.Shell|ProcessStartInfo|Process\.Start|DownloadData|DownloadString|Assembly\.Load)/ nocase
    condition:
        IIS_W3C_Log and $exec
}

/* ----------------------------------------------------------------------------------- */
/* IIS2Bleed: IIS access logs                                                          */
/* ----------------------------------------------------------------------------------- */

rule IIS2BLEED_IISLog_ShortName_Config_Request
{
    meta:
        description = "IIS log has a request for the 8.3 short name of a .config file (e.g. /WEB~1.CON), step 2 of the IIS2Bleed web.config leak"
        cve = "CVE-2026-145705"
        confidence = "medium"
        artifact = "IIS W3C access logs"
        note = "Also produced by IIS short-name enumeration scanners. The confirming signal (404 on the short name, then 206 to the same client) is a SIEM correlation, not YARA."
    strings:
        $req = /\x20(GET|HEAD)\x20\/[^\x20\r\n?]{0,512}~[0-9]{1,2}\.con(fig)?[\x20\/]/ nocase
    condition:
        IIS_W3C_Log and $req
}

/* ----------------------------------------------------------------------------------- */
/* NemesIIS: ASP.NET compilation cache (Temporary ASP.NET Files)                        */
/* ----------------------------------------------------------------------------------- */

rule NEMESIIS_ASPNET_Generated_Source_Injection
{
    meta:
        description = "ASP.NET generated VB source with an #ExternalSource pragma that carries a breakout character or the WinSxS aspnet_webadmin target"
        cve = "CVE-2026-142748"
        confidence = "high"
        artifact = "%WINDIR%\\Microsoft.NET\\Framework*\\v*\\Temporary ASP.NET Files\\**\\*.vb"
        note = "Smoking gun of a NemesIIS compile. Only retained when the app runs with debug=\"true\"; absence proves nothing."
    strings:
        $pragma_tgt  = /#ExternalSource\("[^\r\n"]{0,2048}aspnet_webadmin/ nocase
        $pragma_brk  = /#ExternalSource\("[^\r\n"]{0,2048}(\xE2\x80[\x9C\x9D\xA8]|\xEF\xBC\x82)/ nocase
        $pragma_tgt_w = "aspnet_webadmin" wide nocase
        $ext_w        = "#ExternalSource(" wide nocase
    condition:
        filesize < 5MB and
        ($pragma_tgt or $pragma_brk or ($ext_w and $pragma_tgt_w))
}

rule NEMESIIS_ASPNET_Compiled_WinSxS_Target
{
    meta:
        description = "ASP.NET build-result (.compiled) or App_Web_*.dll referencing a page under WinSxS aspnet_webadmin, which a legitimate app never compiles"
        cve = "CVE-2026-142748"
        confidence = "high (experimental: needs lab validation)"
        artifact = "Temporary ASP.NET Files\\**\\*.compiled, App_Web_*.dll"
        note = "Persists with debug=\"false\". Assumes the exploited virtual path is recorded in the .compiled XML (virtualPath=) and as a UTF-16 user string in the assembly; confirm on a lab compile."
    strings:
        $preserve = "<preserve " ascii
        $vpath    = /virtualPath="[^"]{0,4096}WinSxS[^"]{0,1024}aspnet_webadmin/ nocase
        $appweb   = "App_Web_" ascii
        $winsxs_w = "winsxs" wide nocase
        $webadm_w = "aspnet_webadmin" wide nocase
    condition:
        ($preserve in (0..256) and $vpath) or
        (uint16(0) == 0x5A4D and filesize < 10MB and $appweb and $winsxs_w and $webadm_w)
}

/* ----------------------------------------------------------------------------------- */
/* Post-exploitation: web shells dropped into IIS content                              */
/* ----------------------------------------------------------------------------------- */

rule IIS_ASPX_Webshell_Exec_With_Request_Input
{
    meta:
        description = "ASP.NET page/handler that combines a process-execution or dynamic-load primitive with request-derived input (generic web shell heuristic)"
        cve = "CVE-2026-142748 post-exploitation (not specific)"
        confidence = "medium"
        artifact = "IIS site roots: *.aspx, *.ashx, *.asmx, *.asax"
        note = "Generic. Admin tooling can trip it; triage by first-seen restore point and file age."
    strings:
        $dir1 = "<%@ Page" ascii nocase
        $dir2 = "<%@ WebHandler" ascii nocase
        $dir3 = "<%@ WebService" ascii nocase
        $dir4 = "<%@ Application" ascii nocase
        $dir5 = "<script runat=\"server\"" ascii nocase

        $ex1 = "Process.Start" ascii nocase
        $ex2 = "ProcessStartInfo" ascii nocase
        $ex3 = "Assembly.Load" ascii nocase
        $ex4 = "cmd.exe" ascii nocase
        $ex5 = "powershell" ascii nocase
        $ex6 = /CreateObject\(\s*["']WScript\.Shell/ nocase
        $ex7 = "System.Reflection.Assembly" ascii nocase
        $ex8 = "cmd /c" ascii nocase

        $in1 = "Request.Form" ascii nocase
        $in2 = "Request.QueryString" ascii nocase
        $in3 = "Request.Params" ascii nocase
        $in4 = "Request.Item" ascii nocase
        $in5 = "Request.Files" ascii nocase
        $in6 = /Request\s*\[\s*["']/ nocase
        $in7 = "Request.BinaryRead" ascii nocase
        $in8 = "Request.InputStream" ascii nocase
        $in9 = /Request\s*\(\s*["']/ nocase
    condition:
        filesize < 500KB and any of ($dir*) and any of ($ex*) and any of ($in*)
}

/* ----------------------------------------------------------------------------------- */
/* NemesIIS post-exploitation: encrypted .NET assembly loader                          */
/* ----------------------------------------------------------------------------------- */

rule NEMESIIS_ASPX_Encrypted_Assembly_Loader
{
    meta:
        description = "ASPX page that decrypts POST data (AES/Rijndael ECB) and loads it as a .NET assembly in-memory - the NemesIIS post-exploitation loader (vnrr0x.aspx)"
        cve = "CVE-2026-142748 post-exploitation"
        confidence = "high"
        artifact = "IIS site roots: *.aspx"
        note = "Observed in the wild on a compromised NemesIIS host (AES key 7b8eeb584132631e, ECB/PKCS7). Structural signature is key-agnostic so a rotated key still fires."
    strings:
        $dir    = "<%@ Page" ascii nocase
        $aes    = /RijndaelManaged|AesManaged/ nocase
        $ecb    = "CipherMode.ECB" ascii nocase
        $load   = "Assembly.Load" ascii nocase
        $refl   = "System.Reflection.Assembly" ascii nocase
        $create = "CreateInstance" ascii nocase
    condition:
        filesize < 500KB and $dir and $aes and $ecb and ($load or $refl) and $create
}

/* ----------------------------------------------------------------------------------- */
/* Windows event logs at rest (.evtx)                                                   */
/* ----------------------------------------------------------------------------------- */

rule NEMESIIS_EVTX_Leading_DotDot_Error
{
    meta:
        description = "Application.evtx contains the ASP.NET error raised by the NemesIIS traversal gadget"
        cve = "CVE-2026-142748"
        confidence = "medium"
        artifact = "%WINDIR%\\System32\\winevt\\Logs\\Application.evtx"
        note = "Attempts, successful or not. The string is stored as UTF-16 event data; dirty/unflushed logs in a crash-consistent backup may miss recent records."
    strings:
        $msg = "Cannot use a leading .. to exit above the top directory" wide
    condition:
        uint32(0) == 0x46666C45 and uint32(4) == 0x00656C69 and $msg   // "ElfFile\0"
}

/* ----------------------------------------------------------------------------------- */
/* Exposure / posture (NOT compromise). Run as a separate, opt-in scan.                */
/* ----------------------------------------------------------------------------------- */

rule IIS2BLEED_Posture_WebConfig_Static_MachineKey
{
    meta:
        description = "web.config pins an explicit machineKey; if IIS2Bleed may have leaked this file, the key enables ViewState RCE and must be rotated"
        cve = "CVE-2026-145705"
        confidence = "posture"
        artifact = "IIS site roots: web.config"
        note = "Not an IOC. Common in web farms. Use the earliest restore point containing the same key to scope rotation."
    strings:
        $cfg = "<configuration" ascii nocase
        $mk  = /<machineKey\s[^>]{0,1024}(validationKey|decryptionKey)\s*=\s*"[0-9A-Fa-f]{32,}/ nocase
    condition:
        filesize < 2MB and $cfg and $mk
}

rule IIS2BLEED_Hunt_Kernel_Dump_Bugcheck_0x3B
{
    meta:
        description = "64-bit kernel dump with bugcheck 0x3B (SYSTEM_SERVICE_EXCEPTION), the crash IIS2Bleed causes on failed small-range attempts"
        cve = "CVE-2026-145705"
        confidence = "low"
        artifact = "%WINDIR%\\MEMORY.DMP, %WINDIR%\\Minidump\\*.dmp"
        note = "0x3B has many unrelated causes and http.sys is always loaded, so this only marks IIS hosts worth a closer look. Hunting only."
    condition:
        uint32(0) == 0x45474150 and uint32(4) == 0x34365544 and uint32(0x38) == 0x3B   // "PAGEDU64"
}
