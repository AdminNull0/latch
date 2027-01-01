$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
docker build -f (Join-Path $root "docker/Dockerfile.adversarial") -t latch-adversarial:local $root
if ($LASTEXITCODE -ne 0) { throw "Adversarial image build failed." }
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,mode=1777 latch-adversarial:local
if ($LASTEXITCODE -ne 0) { throw "Adversarial tests failed." }
