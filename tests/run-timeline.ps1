param([Parameter(Mandatory)][string]$ExpectedHash)
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path -LiteralPath 'target\release\sentineltrace.exe').Path
if ((Get-FileHash -LiteralPath $exe).Hash -ne $ExpectedHash) {throw 'Unexpected build'}
$folder = Join-Path 'target' ('v03-' + [guid]::NewGuid().ToString('N'))
$dir = New-Item -ItemType Directory -Path $folder
Write-Output $folder
$log = Join-Path $dir.FullName 'timeline.jsonl'
$python = (Get-Command python.exe).Source
$actor = Start-Process -FilePath $python -WindowStyle Hidden -ArgumentList @('-S','tests\timeline_windows.py','root',$folder) -PassThru
$trace = Start-Process -FilePath $exe -Verb RunAs -WindowStyle Hidden -ArgumentList @('--timeline','--pid',$actor.Id,'--seconds','10','--out',('"' + $log + '"')) -PassThru
$limit = [DateTime]::UtcNow.AddSeconds(6)
while (!(Test-Path -LiteralPath $log) -and !$trace.HasExited -and [DateTime]::UtcNow -lt $limit) { Start-Sleep -Milliseconds 50 }
if (!(Test-Path -LiteralPath $log)) { throw "Timeline failed to start, exit $($trace.ExitCode)" }
New-Item -ItemType File -Path (Join-Path $folder 'start') | Out-Null
$limit = [DateTime]::UtcNow.AddSeconds(4)
while (!(Test-Path -LiteralPath (Join-Path $folder 'child.json')) -and !$actor.HasExited -and [DateTime]::UtcNow -lt $limit) { Start-Sleep -Milliseconds 50 }
& $exe --tree --pid $actor.Id --json | Set-Content -Encoding utf8 -LiteralPath (Join-Path $folder 'tree.jsonl')
New-Item -ItemType File -Path (Join-Path $folder 'finish') | Out-Null
if (!$actor.WaitForExit(9000) -or !$trace.WaitForExit(18000)) {throw 'Fixture or trace timeout'}
Write-Output "Fixture exit $($actor.ExitCode), timeline exit $($trace.ExitCode)"
& $python -S tests\timeline_windows.py verify $folder
if ($LASTEXITCODE -ne 0 -or $trace.ExitCode -ne 0 -or $actor.ExitCode -ne 0) {throw 'Timeline verification failed'}
