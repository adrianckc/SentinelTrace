# Windows source distribution helper. Keep the allowlist explicit so a
# working history, browser profile or local capture cannot enter the ZIP.
param([switch]$Offline, [switch]$Test)
$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
try {
    & .\Build-Release.ps1 -Test:$Test -Offline:$Offline
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    $root = (Resolve-Path -LiteralPath $target).Path
    $release = Join-Path $root 'release'
    $banner = & (Join-Path $release 'sentineltrace.exe') --version
    if ($LASTEXITCODE -ne 0 -or $banner -notmatch '^sentineltrace ([0-9]+\.[0-9]+\.[0-9]+)$') {
        throw 'Could not determine the release version'
    }
    $label = "SentinelTrace-v$($Matches[1])-portable-win-x64"
    $zip = Join-Path $root ($label + '.zip')
    # The example indicator is tied to exact bytes, including line endings.
    $intel = Get-Content -LiteralPath 'Example-intel.json' -Raw -Encoding UTF8 | ConvertFrom-Json
    $marker = @($intel.indicators | Where-Object { $_.id -eq 'LAB-HASH' -and $_.kind -eq 'sha256' })
    if ($marker.Count -ne 1 -or $marker[0].value -ne (Get-FileHash -LiteralPath 'Example-marker.txt' -Algorithm SHA256).Hash) {
        throw 'Example-marker.txt must match LAB-HASH before packaging'
    }
    $files = @(
        'sentineltrace.exe', 'sentineltrace-desktop.exe', 'SentinelTrace.portable',
        'README.md', 'PROTECTION.md', 'INTEGRATIONS.md', 'Webhook.schema.json', 'DESKTOP.md',
        'DETECTION.md', 'HISTORY.md', 'INTELLIGENCE.md', 'REPUTATION.md', 'VERIFICATION.md',
        'Example-intel.json', 'Example-ioc.csv', 'Example-marker.txt', 'Example-report.html',
        'Example-sigma.yml', 'Example.ndjson', 'Example.network.ndjson', 'Example.pcapng',
        'Example.yar', 'Timeline.html', 'exceptions.example.json',
        'Notices/windows.cdx.json', 'Notices/Rust-library.html', 'Notices/ThirdParty.txt',
        'Notices/WebView2-LICENSE.txt', 'Notices/WebView2-NOTICE.txt',
        'Preview/Dashboard-en.png', 'Preview/Events-en.png', 'Preview/Demo-en.png',
        'Preview/Dashboard.png', 'Preview/Events.png', 'Preview/Evidence.png',
        'Preview/History.png', 'Preview/Intelligence.png', 'Preview/Narrow.png',
        'Preview/Protection.png', 'Preview/Packets.png', 'Preview/Pairing.png', 'Preview/Report.png',
        'Preview/Reputation.png', 'Preview/Search.png', 'Preview/Sigma.png', 'Preview/Webhook.png'
    )
    $sources = [ordered]@{}
    foreach ($file in ($files | Sort-Object)) {
        $base = if ($file.EndsWith('.exe')) { $release } else { $PSScriptRoot }
        $source = Get-Item -LiteralPath (Join-Path $base $file)
        if ($source.PSIsContainer -or ($source.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Unexpected release input $file"
        }
        $sources.Add("$label/$file", $source.FullName)
    }
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $stream = [IO.File]::Open($zip, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try {
        $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($entry in $sources.GetEnumerator()) {
                [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $entry.Value, $entry.Key)
            }
        } finally { $archive.Dispose() }
    } finally { $stream.Dispose() }
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        if ($archive.Entries.Count -ne $sources.Count) { throw 'Entry count mismatch' }
        foreach ($entry in $archive.Entries) {
            $inputStream = $entry.Open()
            try { $hash = (Get-FileHash -InputStream $inputStream -Algorithm SHA256).Hash }
            finally { $inputStream.Dispose() }
            if ($hash -ne (Get-FileHash -LiteralPath $sources[$entry.FullName] -Algorithm SHA256).Hash) {
                throw "Package mismatch for $($entry.FullName)"
            }
            $sources.Remove($entry.FullName)
        }
        if ($sources.Count) { throw 'Missing portable package entries' }
    } finally { $archive.Dispose() }
    Write-Output ("$zip  SHA256  " + (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash)
} finally {
    Pop-Location
}
