param([switch]$SkipBuild)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if (-not $SkipBuild) {
        & docker build -q -f docker/Dockerfile.bittorrent -t latch-bittorrent:dev .
        if ($LASTEXITCODE -ne 0) { throw "BitTorrent image build failed" }
    }
    & docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp latch-bittorrent:dev
    if ($LASTEXITCODE -ne 0) { throw "BitTorrent experiment failed" }
} finally {
    Pop-Location
}
