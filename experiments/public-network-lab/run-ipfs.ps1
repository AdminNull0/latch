$ErrorActionPreference = 'Stop'
$Project = 'latch-public-ipfs-' + [guid]::NewGuid().ToString('N').Substring(0,12)
$Compose = Join-Path $PSScriptRoot 'ipfs.compose.yml'
try {
    & docker compose -p $Project -f $Compose up --abort-on-container-exit --exit-code-from probe *> (Join-Path $PSScriptRoot 'ipfs.log')
    $Code = $LASTEXITCODE
    & docker compose -p $Project -f $Compose logs --no-color | ForEach-Object {
        if ("$_" -match '\| (\{.*\})\s*$') { $Matches[1] }
    } | Set-Content -Encoding utf8 (Join-Path $PSScriptRoot 'ipfs.jsonl')
    if ($Code -ne 0) { Write-Warning "IPFS probe exited with code $Code" }
} finally {
    & docker compose -p $Project -f $Compose down --volumes --remove-orphans | Out-Null
}
