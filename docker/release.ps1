param([string]$Version = "0.5.0")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Invalid version" }
    $nodeVersion = (Get-Content -Raw packages/node/package.json | ConvertFrom-Json).version
    $pythonVersion = [regex]::Match((Get-Content -Raw packages/python/pyproject.toml), '(?m)^version\s*=\s*"([^"]+)"').Groups[1].Value
    if ($nodeVersion -ne $Version -or $pythonVersion -ne $Version) { throw "Package versions do not match" }
    $changes = @(git status --porcelain)
    if ($LASTEXITCODE -ne 0 -or $changes.Count -gt 0) { throw "Release requires a clean committed worktree" }
    $commit = (git rev-parse HEAD).Trim()
    $epoch = (git show -s --format=%ct HEAD).Trim()
    $destination = "dist/release/$Version"
    if (Test-Path -LiteralPath $destination) { throw "Release destination already exists" }
    & docker build -f docker/Dockerfile.release --build-arg "RELEASE_COMMIT=$commit" --build-arg "SOURCE_DATE_EPOCH=$epoch" --output "type=local,dest=$destination" .
    if ($LASTEXITCODE -ne 0) { throw "Release build failed" }
    Write-Output "Release artifacts: $destination"
} finally { Pop-Location }
