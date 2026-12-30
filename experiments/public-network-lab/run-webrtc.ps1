$ErrorActionPreference = 'Stop'
$Project = 'latch-public-rtc-' + [guid]::NewGuid().ToString('N').Substring(0,12)
$Compose = Join-Path $PSScriptRoot 'webrtc.compose.yml'
$env:PROBE_TOPIC = 'latch-probe-' + [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$env:PROBE_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
try {
    & docker compose -p $Project -f $Compose up --abort-on-container-exit --exit-code-from sender *> (Join-Path $PSScriptRoot 'webrtc.log')
    $Code = $LASTEXITCODE
    & docker compose -p $Project -f $Compose logs --no-color | ForEach-Object {
        if ("$_" -match '\| (\{.*\})\s*$') { $Matches[1] }
    } | Set-Content -Encoding utf8 (Join-Path $PSScriptRoot 'webrtc.jsonl')
    if ($Code -ne 0) { Write-Warning "WebRTC probe exited with code $Code" }
} finally {
    & docker compose -p $Project -f $Compose down --volumes --remove-orphans | Out-Null
    Remove-Item Env:PROBE_TOPIC, Env:PROBE_KEY -ErrorAction SilentlyContinue
}
