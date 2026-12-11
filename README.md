# NemesIIS and IIS2Bleed detection: YARA rules and IOCs

YARA rules and indicators of compromise for **NemesIIS** (CVE-2026-142748) and
**IIS2Bleed** (CVE-2026-145705), the IIS and ASP.NET Framework vulnerabilities patched
by Microsoft on 8 December 2026.

The rules and IOCs come from a real compromise of a legacy IIS 10 / .NET Framework 4.7.2
server, exploited between 9 and 11 December 2026. The full write-up, including how the
evidence was collected and how the rules changed, is here:
<https://benyoung.blog/blog/nemesiis-legacy-iis-server-compromise/>

This repository contains detection content only. It does not contain exploit code,
exploit requests or working web shells.

## Contents

| Path | What it is |
|---|---|
| `rules/nemesiis_iis2bleed.yar` | 11 YARA rules for artifacts at rest: IIS logs, ASP.NET generated source and build output, Application event logs, web shells and posture checks |
| `iocs/nemesiis-iocs.csv` | File hashes, file name, AES key and 75 attacker IPs, with first and last seen (UTC), hit counts, HTTP status breakdown and provider |
| `iocs/nemesiis-iocs.stix2.json` | The same indicators as a STIX 2.1 bundle, TLP:CLEAR |

## The rules

The rules are content-only, with no modules or external variables, so they work in
scanners that don't supply file names, including backup and restore-point scanning.
Each rule anchors on file-type context and states its confidence in `meta.confidence`.

| Rule | Confidence | Target |
|---|---|---|
| `NEMESIIS_IISLog_WinSxS_WebAdmin_Target` | high | IIS log, request for WinSxS `aspnet_webadmin` |
| `NEMESIIS_IISLog_Unicode_Quote_Breakout` | high | IIS log, curly quotes or U+2028 in the path |
| `NEMESIIS_IISLog_Traversal_Gadgets` | medium | IIS log, cookieless token with three-dot or backslash traversal |
| `IIS2BLEED_IISLog_ShortName_Config_Request` | medium | IIS log, 8.3 short-name request for a `.config` file |
| `NEMESIIS_ASPNET_Generated_Source_Injection` | high | ASP.NET generated `.vb` source |
| `NEMESIIS_ASPNET_Compiled_WinSxS_Target` | high (unvalidated) | `.compiled` / `App_Web_*.dll` |
| `IIS_ASPX_Webshell_Exec_With_Request_Input` | medium | Generic ASP.NET web shell heuristic |
| `NEMESIIS_ASPX_Encrypted_Assembly_Loader` | high | AES-decrypting in-memory assembly loader |
| `NEMESIIS_EVTX_Leading_DotDot_Error` | medium | `Application.evtx`, NemesIIS exception |
| `IIS2BLEED_Posture_WebConfig_Static_MachineKey` | posture | `web.config` with a static `machineKey` |
| `IIS2BLEED_Hunt_Kernel_Dump_Bugcheck_0x3B` | low | `MEMORY.DMP`, bugcheck 0x3B |

Run high and medium rules for default scans. The generic web shell rule can fire on
legitimate admin tooling, so triage its hits by file age and the first restore point
they appear in.

### Validation status

Validated against real artifacts from the compromised server: the IIS log rules, the
EVTX rule, the web shell rule and the loader rule. `NEMESIIS_ASPNET_Compiled_WinSxS_Target`
has not been validated, because no such artifact existed on that server.

## The IOCs

| Type | Indicator | Notes |
|---|---|---|
| SHA256 | `6949B92235070C9D53AFBD7FA8837592207AB4E7942687DE3260F504A8817819` | `s.aspx`, command shell |
| SHA256 | `DBA6791F415DADE18738C9F5211EE8E3397ED601DDFF13B65CD9270FE61200EC` | `vnrr0x.aspx`, encrypted assembly loader |
| File name | `vnrr0x.aspx` | Loader |
| AES key | `7b8eeb584132631e` | `vnrr0x.aspx`, AES/Rijndael, ECB, PKCS7 |

The IP addresses were observed between 9 and 11 December 2026. Most are cloud servers
that rotate and get reassigned, so use them to search your own logs for that window,
not as a standing block list. Patching is the fix. Cloudflare edge addresses have been
removed.

## Credit and licence

The rules are derived from the indicators in
[BLuef0x27/IIS2Bleed-Nemesiis-detection-kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit)
(Apache-2.0), rebuilt for scanning files at rest and then changed based on the real
artifacts recovered. This repository is also licensed under Apache-2.0. See `LICENSE`
and `NOTICE`.

Found a miss or a false positive? Open an issue.
