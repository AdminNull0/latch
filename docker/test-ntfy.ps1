param([switch]$Public, [switch]$SkipBuild, [switch]$Reliability, [switch]$Outbox, [switch]$Worker, [switch]$A2A, [switch]$Tasks,
      [switch]$Mesh, [switch]$Channel, [switch]$Soak, [ValidateRange(1,3600)][int]$SoakSeconds = 120)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
$container = $null
try {
    $localTests = @($Reliability.IsPresent, $Outbox.IsPresent, $Worker.IsPresent, $A2A.IsPresent, $Tasks.IsPresent,
                    $Mesh.IsPresent, $Channel.IsPresent, $Soak.IsPresent | Where-Object { $_ })
    if ($Public -and $localTests.Count -gt 0) { throw "These tests are local only" }
    if ($localTests.Count -gt 1) { throw "Choose one local test" }
    if (-not $SkipBuild) {
        & docker build -q -f docker/Dockerfile.verify -t latch-local-verify:dev .
        if ($LASTEXITCODE -ne 0) { throw "Image build failed" }
    }
    $mount = "type=bind,source=$((Get-Location).Path),target=/repo,readonly"
    if ($Public) {
        # This sends two synthetic encrypted messages to the public ntfy.sh service.
        & docker run --rm --network bridge --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --mount $mount -e PYTHONPATH=/repo/packages/python/src -w /repo latch-local-verify:dev python scripts/ntfy_smoke.py --public
    } else {
        $name = "latch-ntfy-test-" + [guid]::NewGuid().ToString("N").Substring(0, 12)
        $image = "binwiederhier/ntfy:v2.39.0@sha256:0d9454429e6ae94723076da75068319e9ad6a9a0d1a4cf73004ba9f21a48e16d"
        $limits = @()
        if ($Mesh -or $Soak -or $Channel) {
            # The isolated mesh shares one loopback visitor. Allow the test load.
            $limits = @("--visitor-request-limit-burst", "100000", "--visitor-message-daily-limit", "100000",
                        "--visitor-topic-creation-limit-burst", "0")
        }
        $container = & docker run -d --name $name --network none --cap-drop ALL --security-opt no-new-privileges $image serve --listen-http 127.0.0.1:8080 --cache-file /tmp/cache.db @limits
        if ($LASTEXITCODE -ne 0) { throw "ntfy container failed to start" }
        if ($Channel) {
            & docker run --rm --network "container:$container" --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --mount $mount -e LATCH_TEST_NTFY=1 -e PYTHONPATH=/repo/packages/python/src -w /repo latch-local-verify:dev python -m pytest -q -p no:cacheprovider packages/python/tests/test_channel.py packages/python/tests/test_channel_node.py
        } elseif ($Soak) {
            & docker run --rm --network "container:$container" --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --mount $mount -e PYTHONPATH=/repo/packages/python/src -w /repo latch-local-verify:dev python scripts/task_mesh_soak.py --seconds $SoakSeconds
        } elseif ($Mesh) {
            & docker run --rm --network "container:$container" --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --mount $mount -e PYTHONPATH=/repo/packages/python/src -w /repo latch-local-verify:dev python scripts/task_mesh_soak.py --rounds 2
        } elseif ($Tasks) {
            & docker run --rm --network "container:$container" --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --mount $mount -e PYTHONPATH=/repo/packages/python/src -w /repo latch-local-verify:dev python scripts/task_runtime_smoke.py
        } elseif ($A2A) {
            & docker run --rm --network "container:$container" --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --mount $mount -e PYTHONPATH=/repo/packages/python/src -w /repo latch-local-verify:dev python scripts/a2a_smoke.py
        } elseif ($Worker) {
            & docker run --rm --network "container:$container" --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --mount $mount -e PYTHONPATH=/repo/packages/python/src -w /repo latch-local-verify:dev python scripts/ntfy_worker_smoke.py
        } elseif ($Outbox) {
            & docker run --rm --network "container:$container" --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --mount $mount -e PYTHONPATH=/repo/packages/python/src -w /repo latch-local-verify:dev python scripts/ntfy_outbox_smoke.py
        } elseif ($Reliability) {
            & docker run --rm --network "container:$container" --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --mount $mount -e PYTHONPATH=/repo/packages/python/src -w /repo latch-local-verify:dev python scripts/ntfy_reliability.py
        } else {
            & docker run --rm --network "container:$container" --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --mount $mount -e PYTHONPATH=/repo/packages/python/src -w /repo latch-local-verify:dev python scripts/ntfy_smoke.py --local
        }
    }
    if ($LASTEXITCODE -ne 0) { throw "ntfy smoke test failed" }
} finally {
    if ($container) { & docker rm -f $container | Out-Null }
    Pop-Location
}
