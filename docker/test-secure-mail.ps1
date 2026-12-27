param([switch]$SkipBuild)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
$project = "latch-mail-test-" + [guid]::NewGuid().ToString("N").Substring(0, 12)
function Invoke-LatchComposeCheck {
    param([string[]]$Arguments)
    & docker compose -p $project -f docker/secure-mail.compose.yml @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Docker Compose failed: $Arguments" }
}
try {
    if (-not $SkipBuild) {
        & docker build -f docker/Dockerfile.verify -t latch-local-verify:dev .
        if ($LASTEXITCODE -ne 0) { throw "Docker image build failed" }
    }
    Invoke-LatchComposeCheck -Arguments @("run", "--rm", "bootstrap")
    Invoke-LatchComposeCheck -Arguments @("up", "-d", "--wait", "mailbox")
    Invoke-LatchComposeCheck -Arguments @("run", "--rm", "sender")
    Invoke-LatchComposeCheck -Arguments @("run", "--rm", "recipient")
    Write-Output "LATCH_SECURE_MAIL_DOCKER_OK"
} finally {
    # The random project name limits cleanup to resources created by this run.
    & docker compose -p $project -f docker/secure-mail.compose.yml down --volumes --remove-orphans
    if ($LASTEXITCODE -ne 0) { Write-Warning "Cleanup failed for Docker project $project" }
    Pop-Location
}
