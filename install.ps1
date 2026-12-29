param(
    [ValidateSet('Core','Dev','AI')] [string]$Edition = 'Core',
    [string]$Tag = 'v0.2.0',
    [switch]$DownloadOnly
)
$ErrorActionPreference = 'Stop'
Write-Host "`n  >>>_  SLIM WSL" -ForegroundColor Green -NoNewline
Write-Host '   by newnol' -ForegroundColor Cyan
if (!$PSBoundParameters.ContainsKey('Edition') -and !$DownloadOnly -and [Environment]::UserInteractive -and ![Console]::IsInputRedirected -and ![Console]::IsOutputRedirected -and $Host.Name -eq 'ConsoleHost') {
    $options = @('Core','Dev','AI')
    $details = @('Minimal Debian shell','Git, GCC, Python and Node.js','Python, NumPy and scikit-learn')
    $selected = 0
    Write-Host "`n  Choose your edition   /   $Tag" -ForegroundColor Cyan
    if ([Console]::WindowWidth -ge 56 -and [Console]::WindowHeight -ge 10) {
        Write-Host '  Up/Down + Enter   |   1-3 select   |   Esc cancel'
        while ($true) {
            foreach ($i in 0..2) {
                $prefix = if ($selected -eq $i) { '>' } else { ' ' }
                $color = if ($selected -eq $i) { 'Green' } else { 'Gray' }
                Write-Host ('  {0} {1}  {2,-6} {3}' -f $prefix,($i+1),$options[$i],$details[$i]) -ForegroundColor $color
            }
            $key = [Console]::ReadKey($true)
            if ($key.Key -eq 'Escape' -or $key.Key -eq 'Q') { Write-Host '  Cancelled.'; return }
            if ($key.Key -eq 'Enter') { break }
            if ($key.KeyChar -match '^[123]$') { $selected = [int]::Parse([string]$key.KeyChar) - 1; break }
            if ($key.Key -eq 'UpArrow') { $selected = ($selected+2)%3 }
            if ($key.Key -eq 'DownArrow') { $selected = ($selected+1)%3 }
            [Console]::SetCursorPosition(0,[Math]::Max(0,[Console]::CursorTop-3))
        }
    } else {
        do { $answer = Read-Host '1 Core / 2 Dev / 3 AI / Q cancel' } until ($answer -match '^[123q]$')
        if ($answer -eq 'q') { return }
        $selected = [int]$answer - 1
    }
    $Edition = $options[$selected]
}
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

Write-Host "`n        $Edition  /  $Tag  /  $arch  /  Debian 13`n" -ForegroundColor Cyan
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
