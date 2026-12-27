param([switch]$SkipBuild)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
$suffix = [guid]::NewGuid().ToString("N").Substring(0, 12)
$name = "latch-outage-" + $suffix
$volume = "latch-outage-state-" + $suffix
$createdContainer = $false
$createdVolume = $false
try {
    if (-not $SkipBuild) {
        & docker build -q -f docker/Dockerfile.verify -t latch-local-verify:dev .
        if ($LASTEXITCODE -ne 0) { throw "Image build failed" }
    }
    & docker volume create $volume | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Volume creation failed" }
    $createdVolume = $true
    $image = "binwiederhier/ntfy:v2.39.0@sha256:0d9454429e6ae94723076da75068319e9ad6a9a0d1a4cf73004ba9f21a48e16d"
    & docker run -d --name $name --network none --cap-drop ALL --security-opt no-new-privileges $image serve --listen-http 127.0.0.1:8080 --cache-file /tmp/cache.db --cache-duration 20s --manager-interval 5s | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "ntfy startup failed" }
    $createdContainer = $true
    $mount = "type=bind,source=$((Get-Location).Path),target=/repo,readonly"
    function Invoke-OutagePhase {
        param([string]$Phase)
        & docker run --rm --network "container:$name" --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --mount $mount --mount "type=volume,source=$volume,target=/state" -e PYTHONPATH=/repo/packages/python/src -w /repo latch-local-verify:dev python scripts/ntfy_outage.py $Phase
        if ($LASTEXITCODE -ne 0) { throw "Outage phase failed: $Phase" }
    }
    Invoke-OutagePhase "before"
    & docker stop $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "ntfy stop failed" }
    Start-Sleep -Seconds 2
    & docker start $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "ntfy restart failed" }
    Invoke-OutagePhase "after"
    # Keep ntfy down longer than the accelerated 20-second cache TTL.
    & docker stop $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "ntfy stop failed" }
    Start-Sleep -Seconds 25
    & docker start $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "ntfy restart failed" }
    # Allow the 5-second manager interval to prune expired messages.
    Start-Sleep -Seconds 8
    Invoke-OutagePhase "expired"
    Write-Output "LATCH_NTFY_OUTAGE_OK"
} finally {
    if ($createdContainer) { & docker rm -f $name | Out-Null }
    if ($createdVolume) { & docker volume rm $volume | Out-Null }
    Pop-Location
}
