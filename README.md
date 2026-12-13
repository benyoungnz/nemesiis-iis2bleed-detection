# NemesIIS and IIS2Bleed detection: YARA rules and IOCs

YARA rules and indicators of compromise for **NemesIIS** (CVE-2026-142748) and
**IIS2Bleed** (CVE-2026-145705), the IIS and ASP.NET Framework vulnerabilities patched
by Microsoft on 8 December 2026.

The rules and IOCs come from a real compromise of a legacy IIS 10 / .NET Framework 4.7.2
server, exploited between 9 and 11 December 2026. The full write-up, including how the
evidence was collected and how the rules changed, is here:
<https://benyoung.blog/blog/nemesiis-legacy-iis-server-compromise/>

The follow-up, covering how the attack changed after patching, is here:
<https://benyoung.blog/blog/nemesiis-after-the-patch/>

This repository contains detection and hunting content only. It does not contain exploit
code, exploit requests or working web shells.

## Contents

| Path | What it is |
|---|---|
| `rules/nemesiis_iis2bleed.yar` | 13 YARA rules for artifacts at rest: IIS logs, ASP.NET generated source and build output, Application event logs, web shells and posture checks |
| `iocs/nemesiis-iocs.csv` | File hashes, file name, AES key and 75 attacker IPs, with first and last seen (UTC), hit counts, HTTP status breakdown and provider |
| `iocs/nemesiis-iocs.stix2.json` | The same indicators as a STIX 2.1 bundle, TLP:CLEAR |
| `iocs/nemesiis-iocs-postpatch.csv` | 109 source IPs from 12 and 13 December 2026 (UTC), after patching, with timings, daily counts, HTTP status breakdown, payload type and whether each was active before the patch |
| `iocs/nemesiis-iocs-postpatch.stix2.json` | The post-patch IPs as a STIX 2.1 bundle, TLP:CLEAR |
| `tools/Find-NemesIIS.ps1` | Read-only PowerShell script that hunts IIS logs for NemesIIS exploit requests and groups them by payload |
| `data/nemesiis-requests-hourly.csv` | Hourly summary of every exploit request this server logged, 9 to 13 December 2026, by payload and HTTP status, with no request text |

## The rules

The rules are content-only, with no modules or external variables, so they work in
scanners that don't supply file names, including backup and restore-point scanning.
Each rule anchors on file-type context and states its confidence in `meta.confidence`.

| Rule | Confidence | Target |
|---|---|---|
| `NEMESIIS_IISLog_WinSxS_WebAdmin_Target` | high | IIS log, request for WinSxS `aspnet_webadmin` |
| `NEMESIIS_IISLog_Unicode_Quote_Breakout` | high | IIS log, curly quotes or U+2028 in the path |
| `NEMESIIS_IISLog_Traversal_Gadgets` | medium | IIS log, cookieless token with three-dot or backslash traversal |
| `NEMESIIS_IISLog_TraceId_Payload_Variant` | high | IIS log, `X-Trace-Id` / `Math.Pow` payload variant |
| `NEMESIIS_IISLog_Exec_Or_Loader_Payload` | high | IIS log, injected code that runs a command or downloads and loads an assembly |
| `IIS2BLEED_IISLog_ShortName_Config_Request` | medium | IIS log, 8.3 short-name request for a `.config` file |
| `NEMESIIS_ASPNET_Generated_Source_Injection` | high | ASP.NET generated `.vb` source |
| `NEMESIIS_ASPNET_Compiled_WinSxS_Target` | high | `.compiled` / `App_Web_*.dll` |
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
EVTX rule, the web shell rule and the loader rule. A Veeam backup scan of the server's
restore points then validated `NEMESIIS_ASPNET_Compiled_WinSxS_Target` against 33 compiled
`App_Web_default.aspx.*.dll` assemblies. `NEMESIIS_IISLog_TraceId_Payload_Variant` fires on
the 177 real `X-Trace-Id` requests in this server's logs from 10 and 11 December, and on
none of the other 9,137 exploit-signature lines. `NEMESIIS_IISLog_Exec_Or_Loader_Payload`
fires on all 2,171 command requests from 9 to 11 December (including the 14 that returned
200), and on all 352 command and loader requests from 12 and 13 December, and on none of
the requests that only set a marker.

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

The post-patch IPs were observed on 12 and 13 December 2026 (UTC). None got through.
The `payload_type` column says which payload each address sent; every address sent only one. The
`X-Trace-Id` payload also carries a fixed string, `8620796c23fe3517f5235d17db347aff`,
after its `998001` marker, which is more durable to hunt on than the addresses.

## Hunting your own logs

`tools/Find-NemesIIS.ps1` searches IIS W3C logs for requests that reference the WinSxS
`aspnet_webadmin` component, which every NemesIIS exploit request names whatever its payload,
and classifies each one by what its injected code does: `check` (sets a marker such as
`X-Trace-Id`, `X-Marker` or `X-VulTriggered`), `command` (runs a command) or `loader`
(downloads and loads an assembly). Matching ignores case. It's read-only, needs no modules,
and runs on Windows PowerShell 5.1 or PowerShell 7.

```powershell
.\tools\Find-NemesIIS.ps1 -LogPath C:\inetpub\logs\LogFiles -Since 2026-12-01 -OutCsv .\nemesiis-hunt.csv
```

It writes one row per request and prints a summary by date, status, payload and source.
Any `200` is flagged first: on these requests it means the injected code ran. A `500` means
the request reached ASP.NET, so the server was likely unpatched at the time. On a patched
server, expect `400` (rejected by IIS before ASP.NET) and `404` (a component build the server
doesn't have). Add `-IncludeSample` to keep the first 200 characters of each request path,
which is the attacker's payload, for triage.

Run against this server's own logs for 9 to 11 December 2026, it finds all 9,304 exploit
requests, flags the 119 that returned 200 and the 341 that returned 500, and classifies 2,171
as command payloads, matching `NEMESIIS_IISLog_Exec_Or_Loader_Payload`.

## The data

`data/nemesiis-requests-hourly.csv` summarises the 25,644 exploit requests this server logged
from 9 to 13 December 2026, so the numbers in the write-ups can be checked and the charts
redrawn. Each row is one hour, payload and HTTP status:

| Column | Meaning |
|---|---|
| `date_utc`, `hour_utc` | When IIS logged the requests, in UTC |
| `patch` | `before` (9 to 11 December) or `after` (12 and 13 December) |
| `payload_group`, `payload` | The same classification as `Find-NemesIIS.ps1` |
| `http_status` | The status IIS returned |
| `requests` | Number of requests |
| `distinct_sources` | Number of source IPs behind them |

The data stops at 20:06 UTC on 13 December. It contains no request text, component build
numbers or IP addresses; the source IPs are in the IOC files.

## Credit and licence

The rules are derived from the indicators in
[BLuef0x27/IIS2Bleed-Nemesiis-detection-kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit)
(Apache-2.0), rebuilt for scanning files at rest and then changed based on the real
artifacts recovered. This repository is also licensed under Apache-2.0. See `LICENSE`
and `NOTICE`.

Found a miss or a false positive? Open an issue.
