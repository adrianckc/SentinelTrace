# Use a process-local rustc path mapping, including when Cargo home has spaces.
param([switch]$Offline, [switch]$Test)
$ErrorActionPreference = 'Stop'
$before = $env:CARGO_ENCODED_RUSTFLAGS
$beforeMsvc = $env:_CL_
Push-Location -LiteralPath $PSScriptRoot
try {
    # OpenSSL diagnostic file names otherwise contain absolute paths to the
    # build host. Keep error codes and messages, omit __FILE__ in libcrypto.
    $env:_CL_ = ($beforeMsvc + ' /DOPENSSL_NO_FILENAMES').Trim()
    $cargoHome = if ($env:CARGO_HOME) {
        [System.IO.Path]::GetFullPath($env:CARGO_HOME)
    } else {
        Join-Path $HOME '.cargo'
    }
    $flags = @()
    if ($before) {
        $flags += $before
    } elseif ($env:RUSTFLAGS) {
        $flags += $env:RUSTFLAGS.Trim() -split '\s+'
    }
    # Include the MSVC runtime in both Windows binaries. The setting also
    # reaches cc-rs when compiling the bundled SQLite library.
    $flags += "-Ctarget-feature=+crt-static"
    $flags += "--remap-path-prefix=$PSScriptRoot=/sentineltrace"
    $flags += "--remap-path-prefix=$cargoHome=/cargo"
    $env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]31
    $options = @('--locked', '--release')
    if ($Offline) { $options += '--offline' }
    if ($Test) {
        & cargo test @options
        if ($LASTEXITCODE -ne 0) { throw 'Release test failed' }
    }
    & cargo build @options
    if ($LASTEXITCODE -ne 0) { throw 'Release build failed' }
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    foreach ($binary in @('sentineltrace.exe', 'sentineltrace-desktop.exe')) {
        $file = Join-Path $target (Join-Path 'release' $binary)
        $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $file).Path)
        $pattern = '(?i)[a-z]:[\\/]users[\\/]'
        if ([Text.Encoding]::UTF8.GetString($bytes) -match $pattern -or
            [Text.Encoding]::Unicode.GetString($bytes) -match $pattern -or
            [Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1) -match $pattern) {
            throw 'Review local user paths in this binary before distribution'
        }
        Write-Output ("$binary  SHA256  " + (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash)
    }
} finally {
    $env:_CL_ = $beforeMsvc
    $env:CARGO_ENCODED_RUSTFLAGS = $before
    Pop-Location
}
