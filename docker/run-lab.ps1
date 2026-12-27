param(
    [ValidateRange(1, 1000)][int]$LoadCount = 25,
    [ValidateRange(2, 120)][int]$TimeLimitMinutes = 15
)

$ErrorActionPreference = "Stop"
$project = "latchlab-" + [guid]::NewGuid().ToString("N").Substring(0, 12)
$composeFile = Join-Path $PSScriptRoot "lab.compose.yml"
$output = Join-Path $PSScriptRoot ("lab-results/" + $project)
New-Item -ItemType Directory -Force $output | Out-Null
$compose = @("compose", "-f", $composeFile, "-p", $project)
$previousLoad = $env:LATCH_LAB_LOAD_COUNT
$env:LATCH_LAB_LOAD_COUNT = "$LoadCount"
$exitCode = 1
try {
    & docker @compose up --build -d
    if ($LASTEXITCODE -ne 0) { throw "Docker Compose failed to start the lab." }
    $controller = (& docker @compose ps -a -q controller).Trim()
    if (-not $controller) { throw "Controller container was not created." }
    $deadline = (Get-Date).AddMinutes($TimeLimitMinutes)
    while ($true) {
        $status = (& docker inspect --format "{{.State.Status}}" $controller).Trim()
        if ($LASTEXITCODE -ne 0) { throw "Cannot inspect the controller." }
        if ($status -eq "exited" -or $status -eq "dead") { break }
        if ((Get-Date) -gt $deadline) { throw "Lab exceeded the time limit." }
        $containers = @(& docker @compose ps -q | Where-Object { $_ })
        if ($containers.Count -gt 0) {
            $samples = @(& docker stats --no-stream --format "{{json .}}" @containers)
            if ($LASTEXITCODE -eq 0 -and $samples.Count -gt 0) {
                [IO.File]::AppendAllText((Join-Path $output "docker-stats.jsonl"),
                    (($samples -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
            }
        }
        Start-Sleep -Seconds 2
    }
    $exitCode = [int]((& docker inspect --format "{{.State.ExitCode}}" $controller).Trim())
    & docker @compose cp "controller:/state/report.json" (Join-Path $output "report.json")
    if ($LASTEXITCODE -ne 0) { throw "The controller did not produce a report." }
    & docker @compose logs --no-color controller
} finally {
    # The unique project name confines removal to this run's containers and volumes.
    & docker @compose down --volumes --remove-orphans
    $env:LATCH_LAB_LOAD_COUNT = $previousLoad
    Write-Host "Lab results: $output"
}
exit $exitCode
