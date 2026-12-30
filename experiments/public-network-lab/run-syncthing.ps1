$ErrorActionPreference = 'Stop'
$Project = 'latch-public-sync-' + [guid]::NewGuid().ToString('N').Substring(0,12)
$Compose = Join-Path $PSScriptRoot 'syncthing.compose.yml'
$env:ST_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
try {
    & docker compose -p $Project -f $Compose run --rm --no-deps init
    if ($LASTEXITCODE -ne 0) { throw 'Volume initialization failed' }
    & docker compose -p $Project -f $Compose up --abort-on-container-exit --exit-code-from probe a b probe *> (Join-Path $PSScriptRoot 'syncthing.log')
    $Code = $LASTEXITCODE
    & docker compose -p $Project -f $Compose logs --no-color | ForEach-Object {
        if ("$_" -match 'probe-1\s+\| (\{.*\})\s*$') { $Matches[1] }
    } | Set-Content -Encoding utf8 (Join-Path $PSScriptRoot 'syncthing.jsonl')
    if ($Code -ne 0) { Write-Warning "Syncthing probe exited with code $Code" }
} finally {
    & docker compose -p $Project -f $Compose down --volumes --remove-orphans | Out-Null
    Remove-Item Env:ST_KEY -ErrorAction SilentlyContinue
}
