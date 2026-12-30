$ErrorActionPreference = 'Stop'
$Project = 'latch-public-iroh-' + [guid]::NewGuid().ToString('N').Substring(0,12)
$Compose = Join-Path $PSScriptRoot 'iroh.compose.yml'
try {
    & docker compose -p $Project -f $Compose up --abort-on-container-exit --exit-code-from sender *> (Join-Path $PSScriptRoot 'iroh.log')
    $Code = $LASTEXITCODE
    & docker compose -p $Project -f $Compose logs --no-color | ForEach-Object {
        if ("$_" -match '\| (\{.*\})\s*$') { $Matches[1] }
    } | Set-Content -Encoding utf8 (Join-Path $PSScriptRoot 'iroh.jsonl')
    if ($Code -ne 0) { throw "Iroh probe failed with exit code $Code" }
} finally {
    & docker compose -p $Project -f $Compose down --volumes --remove-orphans | Out-Null
}
