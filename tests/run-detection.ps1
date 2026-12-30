param([Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedHash, [switch]$WithException)
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path -LiteralPath 'target\release\sentineltrace.exe').Path
if ((Get-FileHash -LiteralPath $exe).Hash -ne $ExpectedHash) { throw 'Unexpected build' }
if ((& $exe --version) -ne 'sentineltrace 0.9.0') { throw 'Expected v0.9.0' }
$folder = Join-Path 'target' ('v04-' + [guid]::NewGuid().ToString('N'))
$dir = New-Item -ItemType Directory -Path $folder
$log = Join-Path $dir.FullName 'timeline.jsonl'
$python = (Get-Command python.exe).Source
Write-Output $folder
$policyArgs = @()
if ($WithException) {
    & $python -B -S tests\detection_windows.py policy $folder
    if ($LASTEXITCODE -ne 0) { throw 'Could not prepare the temporary scoped exception' }
    $policy = Join-Path $dir.FullName 'live-policy.json'
    $policyArgs = @('--exceptions',('"' + $policy + '"'))
}
$actor = Start-Process -FilePath $python -WindowStyle Hidden -ArgumentList @('-B','-S','tests\detection_windows.py','root',$folder) -PassThru
$trace = $null
$live = 0
try {
    if ($actor.HasExited) { throw 'The test process exited before recording' }
    $options = @('--timeline','--detect','--pid',$actor.Id,'--seconds','12','--out',('"' + $log + '"')) + $policyArgs
    $trace = Start-Process -FilePath $exe -Verb RunAs -WindowStyle Hidden -ArgumentList $options -PassThru
    $limit = [DateTime]::UtcNow.AddSeconds(6)
    while (!(Test-Path -LiteralPath $log) -and !$trace.HasExited -and [DateTime]::UtcNow -lt $limit) { Start-Sleep -Milliseconds 50 }
    if (!(Test-Path -LiteralPath $log)) { throw "Timeline failed to start, exit $($trace.ExitCode)" }
    $start = [DateTime]::UtcNow
    New-Item -ItemType File -Path (Join-Path $folder 'start') | Out-Null
    $limit = $start.AddSeconds(5)
    while (!(Test-Path -LiteralPath (Join-Path $folder 'child.json')) -and !$actor.HasExited -and [DateTime]::UtcNow -lt $limit) { Start-Sleep -Milliseconds 50 }
    if ($actor.HasExited) { throw 'Test process exited early' }
    & $exe --tree --pid $actor.Id --json | Set-Content -Encoding utf8 -LiteralPath (Join-Path $folder 'tree.jsonl')
    if ($LASTEXITCODE -ne 0) { throw 'Tree snapshot failed' }
    $limit = $start.AddSeconds(7)
    while (!$actor.HasExited -and !$trace.HasExited -and [DateTime]::UtcNow -lt $limit) {
        $live = @(Select-String -LiteralPath $log -SimpleMatch '"event":"alert"' -Encoding UTF8).Count
        if ($live -ge 3) { break }
        Start-Sleep -Milliseconds 100
    }
    $elapsed = [Math]::Round(([DateTime]::UtcNow - $start).TotalMilliseconds)
    Write-Output "Alerts visible during capture with parent and child still running: $live after $elapsed ms"
} finally {
    New-Item -ItemType File -Path (Join-Path $folder 'finish') | Out-Null
    if (!(Test-Path -LiteralPath (Join-Path $folder 'start'))) {
        New-Item -ItemType File -Path (Join-Path $folder 'start') | Out-Null
    }
    if ($null -ne $trace -and !$trace.WaitForExit(18000)) { throw 'Observer timeout' }
}
if (!$actor.WaitForExit(5000)) { throw 'Fixture timeout' }
Write-Output "Fixture exit $($actor.ExitCode), timeline exit $($trace.ExitCode)"
& $python -B -S tests\detection_windows.py verify $folder
if ($LASTEXITCODE -ne 0 -or $trace.ExitCode -ne 0 -or $actor.ExitCode -ne 0 -or $live -ne 3) { throw 'Detection verification failed' }
Write-Output (Get-FileHash -LiteralPath $log).Hash
