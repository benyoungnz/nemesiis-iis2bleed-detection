<#
.SYNOPSIS
    Hunts IIS W3C logs for NemesIIS (CVE-2026-142748) exploit requests and groups them by payload.

.DESCRIPTION
    Read-only. Searches IIS access logs for requests that reference the WinSxS aspnet_webadmin
    component, which every NemesIIS exploit request names, whatever its payload. Each match is
    classified by what its injected code does:

      check    sets a marker to confirm the code ran (X-Trace-Id, X-Marker, X-VulTriggered, ...)
      command  runs a command, usually taken from a request header
      loader   downloads a .NET assembly and loads it in memory

    Matching ignores case, so random-capital variants are grouped correctly.

    How to read the status codes:
      200  the injected code ran. Treat the server as compromised.
      500  the request reached ASP.NET and failed. The server is likely unpatched.
      400  on a patched server, IIS rejected the request before ASP.NET saw it.
      404  the attacker guessed a component build that isn't on this server.

    Writes one row per matching request to a CSV and prints a summary. Run it on the IIS server
    (or against a copy of its logs) as a user who can read the log folder.

    Source: https://github.com/benyoungnz/nemesiis-iis2bleed-detection
    Write-up: https://benyoung.blog/blog/nemesiis-after-the-patch/

.PARAMETER LogPath
    One or more folders to search recursively for u_ex*.log files.
    Default: C:\inetpub\logs\LogFiles

.PARAMETER Since
    Only include requests on or after this date (UTC, as IIS logs it). Default: 1 December 2026.

.PARAMETER OutCsv
    Where to write the per-request CSV. Default: .\nemesiis-hunt.csv

.PARAMETER IncludeSample
    Add the first 200 characters of each request path to the CSV, with non-ASCII characters
    replaced by '?'. Off by default, because the path carries the attacker's payload.

.EXAMPLE
    .\Find-NemesIIS.ps1
.EXAMPLE
    .\Find-NemesIIS.ps1 -LogPath D:\Logs\IIS -Since 2026-12-09 -OutCsv D:\IR\nemesiis.csv -IncludeSample
#>
[CmdletBinding()]
param(
    [string[]]$LogPath = @('C:\inetpub\logs\LogFiles'),
    [datetime]$Since = '2026-12-01',
    [string]$OutCsv = '.\nemesiis-hunt.csv',
    [switch]$IncludeSample
)

$ErrorActionPreference = 'Stop'
$sinceText = $Since.ToString('yyyy-MM-dd')

function Get-Payload([string]$stem) {
    $t = $stem.ToLowerInvariant()
    if ($t -match 'downloaddata|downloadstring|assembly\.load')               { return 'loader', 'download and load assembly' }
    if ($t -match 'wscript\.shell|processstartinfo|process\.start|powershell') { return 'command', 'run command' }
    if ($t -match 'math\.pow|x-trace-id')                                     { return 'check', 'X-Trace-Id' }
    if ($t -match 'x-vultriggered')                                           { return 'check', 'X-VulTriggered' }
    if ($t -match 'lkx-math')                                                 { return 'check', 'Lkx-Math' }
    if ($t -match 'nemesiis-r')                                               { return 'check', 'NEMESIIS-RCE' }
    if ($t -match 'nx-z')                                                     { return 'check', 'Nx-zD' }
    if ($t -match 'x-marker|hackedhacked')                                    { return 'check', 'X-Marker' }
    if ($t -match 'r\.write\(')                                               { return 'check', 'body token' }
    if ($t -match 'shared\+sub\+new|httpcontext')                             { return 'check', 'other' }
    return 'none', 'no payload seen'
}

$files = foreach ($p in $LogPath) {
    if (-not (Test-Path -LiteralPath $p)) { Write-Warning "Log path not found: $p"; continue }
    Get-ChildItem -LiteralPath $p -Recurse -File -Filter 'u_ex*.log'
}
if (-not $files) { Write-Warning 'No u_ex*.log files found.'; return }
Write-Host ("Searching {0} log files from {1} onwards..." -f @($files).Count, $sinceText)

$rows = [System.Collections.Generic.List[object]]::new()
foreach ($f in $files) {
    $hits = Select-String -LiteralPath $f.FullName -Pattern '^#Fields:', 'WinSxS|aspnet_webadmin'
    $fields = $null
    foreach ($h in $hits) {
        $line = $h.Line
        if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(8).Trim() -split ' '; continue }
        if ($line.StartsWith('#') -or -not $fields) { continue }
        $v = $line -split ' '
        if ($v.Count -ne $fields.Count) { continue }
        $r = @{}; for ($i = 0; $i -lt $fields.Count; $i++) { $r[$fields[$i]] = $v[$i] }
        if ($r['date'] -lt $sinceText) { continue }
        $stem = "$($r['cs-uri-stem'])"
        if ($stem -notmatch 'WinSxS|aspnet_webadmin') { continue }   # match in the path, not the query or user agent
        $group, $payload = Get-Payload $stem
        $row = [ordered]@{
            Date     = $r['date']
            Time     = $r['time']
            Site     = $f.Directory.Name
            ClientIP = $r['c-ip']
            Method   = $r['cs-method']
            Status   = $r['sc-status']
            Group    = $group
            Payload  = $payload
        }
        if ($IncludeSample) {
            $s = $stem -replace '[^\x20-\x7E]', '?'
            $row.Sample = if ($s.Length -gt 200) { $s.Substring(0, 200) + '...' } else { $s }
        }
        $rows.Add([pscustomobject]$row)
    }
}

if ($rows.Count -eq 0) { Write-Host "No NemesIIS exploit requests found since $sinceText."; return }
$csvArgs = @{ LiteralPath = $OutCsv; Encoding = 'UTF8' }
if ($PSVersionTable.PSVersion.Major -lt 6) { $csvArgs.NoTypeInformation = $true }   # Windows PowerShell 5.1 adds a type header otherwise
$rows | Export-Csv @csvArgs

Write-Host ("`n{0:N0} NemesIIS exploit requests since {1}. Written to {2}" -f $rows.Count, $sinceText, (Resolve-Path $OutCsv))

$ran = @($rows | Where-Object Status -eq '200')
$reached = @($rows | Where-Object Status -eq '500')
if ($ran.Count -or $reached.Count) {
    if ($ran.Count) { Write-Warning ("{0} requests returned 200: the injected code ran. Treat the server as compromised." -f $ran.Count) }
    if ($reached.Count) { Write-Warning ("{0} requests returned 500: they reached ASP.NET, so the server was likely unpatched at the time." -f $reached.Count) }
    Write-Warning 'Top sources of 200 and 500 responses (IP, status, payload):'
    @($ran) + @($reached) | Group-Object ClientIP, Status, Payload | Sort-Object Count -Descending | Select-Object -First 15 |
        ForEach-Object { Write-Warning ("  {0,6}  {1}" -f $_.Count, $_.Name) }
} else {
    Write-Host 'No request returned 200 or 500.' -ForegroundColor Green
}

function Show-Group($title, $prop, $top = 0) {
    Write-Host "`n=== $title ==="
    $g = $rows | Group-Object $prop | Sort-Object Count -Descending
    if ($top) { $g = $g | Select-Object -First $top }
    $g | ForEach-Object { Write-Host ("  {0,7:N0}  {1}" -f $_.Count, $_.Name) }
}
Show-Group 'By date' Date
Show-Group 'By status' Status
Show-Group 'By payload (group, payload)' Group, Payload
Show-Group 'By source IP (top 20)' ClientIP 20
Write-Host "`nIf IIS sits behind a proxy or load balancer, ClientIP is the proxy. Correlate with its logs or an X-Forwarded-For field."
