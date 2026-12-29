param(
    [ValidateSet('Core','Dev','AI')] [string]$Edition = 'Core',
    [string]$Tag = 'v0.2.0',
    [switch]$DownloadOnly
)
$ErrorActionPreference = 'Stop'
$Edition = @{'Core'='Core'; 'Dev'='Dev'; 'AI'='AI'}[$Edition]
if ($Tag -cnotmatch '^(v\d+\.\d+\.\d+|weekly-\d+)$') { throw 'Invalid tag' }
$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($arch -notin 'AMD64','ARM64') { throw 'WSL2 x64 or ARM64 required' }
$version = $Tag.TrimStart('v')
$file = "Slim-$Edition-$version-$($arch.ToLowerInvariant()).wsl"
$base = "https://github.com/newnol/slim-wsl/releases/download/$Tag"
$steps = if ($DownloadOnly) { 3 } else { 4 }
$timer = [Diagnostics.Stopwatch]::StartNew()
$live = $Host.Name -eq 'ConsoleHost' -and ![Console]::IsOutputRedirected -and [Console]::WindowWidth -ge 72

function Show-Step($number, $label) {
    Write-Host "  [$number/$steps] " -NoNewline -ForegroundColor Cyan
    Write-Host $label
}
function Show-Status([string]$line, [switch]$Done) {
    if ($live) {
        Write-Host ("`r        " + $line.PadRight(62)) -NoNewline -ForegroundColor Green
        if ($Done) { Write-Host '' }
    } elseif ($Done) { Write-Host "        $line" }
}
function Receive-Image($url, $destination) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $response = $null
    $output = $null
    try {
        $request = $http.GetAsync($url, [Net.Http.HttpCompletionOption]::ResponseHeadersRead)
        while (!$request.IsCompleted) {
            Show-Status ("Connecting to GitHub ... {0}s" -f [int]$clock.Elapsed.TotalSeconds)
            Start-Sleep -Milliseconds 200
        }
        $response = $request.GetAwaiter().GetResult()
        $null = $response.EnsureSuccessStatusCode()
        $total = $response.Content.Headers.ContentLength
        $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $output = [IO.File]::Create($destination)
        $buffer = New-Object byte[] 131072
        $next = 0
        $clock.Restart()
        do {
            $read = $stream.ReadAsync($buffer, 0, $buffer.Length)
            $deadline = $clock.ElapsedMilliseconds + 60000
            do {
                if ($clock.ElapsedMilliseconds -ge $next) {
                    $size = $output.Length / 1MB
                    $rate = $size / [Math]::Max(0.1, $clock.Elapsed.TotalSeconds)
                    $line = '{0:N1} MiB  {1:N1} MiB/s' -f $size,$rate
                    if ($total -gt 0) {
                        $ratio = [Math]::Min(1.0, $output.Length / $total)
                        $bar = ('=' * [int][Math]::Floor(18 * $ratio)).PadRight(18,'.')
                        $line = '[{0}] {1,3}%  {2:N1}/{3:N1} MiB  {4:N1} MiB/s' -f $bar,[Math]::Floor(100*$ratio),$size,($total/1MB),$rate
                    }
                    Show-Status $line
                    $next = $clock.ElapsedMilliseconds + 200
                }
                if ($clock.ElapsedMilliseconds -gt $deadline) { throw 'No download data for 60 seconds. Check your connection and retry.' }
            } until ($read.Wait(200))
            $count = $read.GetAwaiter().GetResult()
            $output.Write($buffer, 0, $count)
        } while ($count -gt 0)
        if ($total -gt 0 -and $output.Length -ne $total) { throw 'Incomplete image download' }
        Show-Status ('[==================] 100%  {0:N1} MiB in {1:N1}s' -f ($output.Length/1MB),$clock.Elapsed.TotalSeconds) -Done
    } finally {
        if ($output) { $output.Dispose() }
        if ($response) { $response.Dispose() }
    }
}

Write-Host "`n  >>>_  SLIM WSL" -ForegroundColor Green
Write-Host "        $Edition  /  $Tag  /  $arch  /  Debian 13`n" -ForegroundColor Cyan
Add-Type -AssemblyName System.Net.Http
$http = [Net.Http.HttpClient]::new()
$dir = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $dir
$path = Join-Path $dir $file
$keep = $false
try {
    Show-Step 1 'Checking release details'
    if ($Tag -eq 'v0.1.0') {
        if ($file -ne 'Slim-Core-0.1.0-amd64.wsl') { throw 'v0.1.0 is Core x64 only' }
        $hash = 'f11470c878703135577d980d2369bd5b23ae642d526339921789581aa62a7dee'
    } else {
        $manifest = $http.GetStringAsync("$base/SHA256SUMS")
        while (!$manifest.IsCompleted) {
            Show-Status ('Fetching SHA256SUMS ... {0}s' -f [int]$timer.Elapsed.TotalSeconds)
            Start-Sleep -Milliseconds 200
        }
        $row = @($manifest.GetAwaiter().GetResult() -split '\r?\n' | Where-Object { $_ -cmatch ('^[a-f0-9]{64}  ' + [regex]::Escape($file) + '$') })
        if ($row.Count -ne 1) { throw "No unique checksum for $file" }
        $hash = $row[0].Substring(0,64)
    }
    Show-Status $file -Done
    Show-Step 2 'Downloading image'
    Receive-Image "$base/$file" $path
    Show-Step 3 'Verifying SHA256'
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $hash) { throw 'SHA256 mismatch. The image was not installed.' }
    Show-Status 'Checksum matched' -Done
    if ($DownloadOnly) { $keep = $true; Write-Output $path; return }
    Show-Step 4 "Installing Slim-$Edition into WSL 2"
    $start = $timer.Elapsed.TotalSeconds
    $info = [Diagnostics.ProcessStartInfo]::new('wsl.exe', "--install --from-file `"$path`" --name Slim-$Edition --no-launch")
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.StandardOutputEncoding = [Text.Encoding]::Unicode
    $process = [Diagnostics.Process]::Start($info)
    $log = $process.StandardOutput.ReadToEndAsync()
    while (!$process.WaitForExit(250)) {
        $frame = '|/-\'[[int][Math]::Floor(($timer.ElapsedMilliseconds / 250) % 4)]
        Show-Status ('{0}  Setting up the filesystem ... {1}s' -f $frame,[int]($timer.Elapsed.TotalSeconds-$start))
    }
    if ($process.ExitCode -ne 0) {
        Write-Host "`n$($log.GetAwaiter().GetResult())"
        throw "WSL install failed (exit $($process.ExitCode)). Check WSL version and existing distro names."
    }
    Show-Status ('Slim-{0} ready in {1:N1}s' -f $Edition,$timer.Elapsed.TotalSeconds) -Done
    Write-Host "`n  Create your Linux account with:  wsl -d Slim-$Edition`n" -ForegroundColor Cyan
} catch {
    Write-Host "`n  Stopped: $($_.Exception.Message)" -ForegroundColor Red
    throw
} finally {
    $http.Dispose()
    if (-not $keep) { Remove-Item -LiteralPath $dir -Force -Recurse }
}
