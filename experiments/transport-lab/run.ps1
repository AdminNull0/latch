param(
    [string[]] $Modes = @('iroh', 'iroh-relay', 'libp2p', 'libp2p-relay', 'webrtc', 'webrtc-turn', 'mqtt', 'hybrid'),
    [string] $Sizes = '1,1024,131072,1048576,10485760,104857600',
    [ValidateRange(1, 100)] [int] $Rounds = 3,
    [string] $OutputDirectory = (Join-Path $PSScriptRoot 'results')
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$compose = Join-Path $PSScriptRoot 'compose.yml'
$override = Join-Path $PSScriptRoot 'libp2p.compose.yml'
$previousMode = $env:MODE
$previousSizes = $env:SIZES
$previousRounds = $env:ROUNDS
$previousTurn = $env:TURN_PASSWORD
$failures = @()
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
Push-Location $root
try {
    & docker build -q -f experiments/transport-lab/Dockerfile -t latch-transport-lab:local .
    if ($LASTEXITCODE -ne 0) { throw 'Python image build failed' }
    & docker build -q -f experiments/transport-lab/Dockerfile.node -t latch-transport-node:local .
    if ($LASTEXITCODE -ne 0) { throw 'Node image build failed' }
    foreach ($mode in $Modes) {
        if ($mode -notin @('iroh', 'iroh-relay', 'libp2p', 'libp2p-relay', 'webrtc', 'webrtc-turn', 'mqtt', 'hybrid')) { throw "Unknown mode $mode" }
        $project = "latch-bench-$PID-$mode"
        $arguments = @('compose', '-p', $project, '-f', $compose)
        if ($mode -in @('libp2p', 'libp2p-relay')) { $arguments += @('-f', $override) }
        if ($mode -eq 'libp2p-relay') { $arguments += @('-f', (Join-Path $PSScriptRoot 'libp2p-relay.compose.yml')) }
        if ($mode -eq 'webrtc-turn') {
            $env:TURN_PASSWORD = [guid]::NewGuid().ToString('N')
            $arguments += @('-f', (Join-Path $PSScriptRoot 'turn.compose.yml'))
        }
        if ($mode -eq 'iroh-relay') {
            $arguments = @('compose', '-p', $project, '-f', (Join-Path $PSScriptRoot 'iroh-relay.compose.yml'))
        }
        $env:MODE = $mode
        $env:SIZES = $Sizes
        $env:ROUNDS = "$Rounds"
        Write-Output "Running $mode"
        try {
            & docker @arguments up --abort-on-container-exit --exit-code-from sender
            $exitCode = $LASTEXITCODE
            $lines = & docker @arguments logs --no-color
            $records = foreach ($line in $lines) {
                if ($line -match '\| (\{.*\})\s*$') {
                    try { $record = $Matches[1] | ConvertFrom-Json; $Matches[1] }
                    catch { Write-Warning 'Invalid JSON log record' }
                }
            }
            $records | Set-Content -Encoding utf8 (Join-Path $OutputDirectory "$mode.jsonl")
            if ($exitCode -ne 0) { $failures += $mode; Write-Warning "$mode failed with exit code $exitCode" }
        } finally {
            & docker @arguments down -v
        }
    }
} finally {
    $env:MODE = $previousMode
    $env:SIZES = $previousSizes
    $env:ROUNDS = $previousRounds
    $env:TURN_PASSWORD = $previousTurn
    Pop-Location
}
if ($failures.Count) { throw "Failed modes: $($failures -join ', ')" }
