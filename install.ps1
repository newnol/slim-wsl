param(
    [ValidateSet('Core','Dev','AI')] [string]$Edition = 'Core',
    [string]$Tag = 'v0.2.0',
    [switch]$DownloadOnly
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Edition = @{'Core'='Core'; 'Dev'='Dev'; 'AI'='AI'}[$Edition]
if ($Tag -notmatch '^(v\d+\.\d+\.\d+|weekly-\d+)$') { throw 'Invalid tag' }
$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($arch -notin 'AMD64','ARM64') { throw 'WSL2 x64 or ARM64 required' }
$version = $Tag.TrimStart('v')
$file = "Slim-$Edition-$version-$($arch.ToLowerInvariant()).wsl"
$base = "https://github.com/newnol/slim-wsl/releases/download/$Tag"
$dir = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $dir
$path = Join-Path $dir $file
$keep = $false
try {
    if ($Tag -eq 'v0.1.0') {
        if ($file -ne 'Slim-Core-0.1.0-amd64.wsl') { throw 'v0.1.0 is Core x64 only' }
        $hash = 'f11470c878703135577d980d2369bd5b23ae642d526339921789581aa62a7dee'
    } else {
        $manifest = Join-Path $dir 'SHA256SUMS'
        Invoke-WebRequest -UseBasicParsing "$base/SHA256SUMS" -OutFile $manifest
        $row = @(Get-Content $manifest | Where-Object { $_ -cmatch ('^[a-f0-9]{64}  ' + [regex]::Escape($file) + '$') })
        if ($row.Count -ne 1) { throw "No unique checksum for $file" }
        $hash = $row[0].Substring(0,64)
    }
    Invoke-WebRequest -UseBasicParsing "$base/$file" -OutFile $path
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $hash) { throw 'SHA256 mismatch' }
    if ($DownloadOnly) { $keep = $true; Write-Output $path; return }
    wsl.exe --install --from-file $path --name "Slim-$Edition" --no-launch
    if ($LASTEXITCODE -ne 0) { throw 'WSL install failed. Check WSL version and existing distro names.' }
    Write-Host "Run wsl -d Slim-$Edition to create your Linux account."
} finally {
    if (-not $keep) { Remove-Item -LiteralPath $dir -Force -Recurse }
}
