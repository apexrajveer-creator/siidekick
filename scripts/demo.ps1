# Siidekick single-command demo for Windows PowerShell (same steps as scripts/demo.sh).
# Uses the project's .venv directly, so `uv` does not need to be on PATH (run `uv sync` once first).
#
#   powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
#   $env:KEEP = "1"; powershell -ExecutionPolicy Bypass -File scripts/demo.ps1   # leave servers running
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$root = (Get-Location).Path
$env:PYTHONPATH = $root
$env:PYTHONIOENCODING = "utf-8"
$RT = "redteam.siidekick_redteam"
$V = Join-Path $root ".venv\Scripts"
$py = Join-Path $V "python.exe"
$sentinel = Join-Path $V "sentinel.exe"
$siid = Join-Path $V "siidekick.exe"
$audit = Join-Path $V "siidekick-audit.exe"

if (-not (Test-Path $py)) {
    if (Get-Command uv -ErrorAction SilentlyContinue) { uv sync --quiet }
    else { throw "No .venv found. Install uv (pip install uv) and run: uv sync" }
}
$busy = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 8100, 8200, 8300 }
if ($busy) {
    throw "Ports 8100/8200/8300 are in use: an earlier demo is still running. Press Ctrl+C in that window (or close it), then run this again."
}
New-Item -ItemType Directory -Force .demo | Out-Null
if (Test-Path audit) { Remove-Item -Recurse -Force audit }

function Say($msg) { Write-Host "`n== $msg" -ForegroundColor Yellow }
$procs = @()

try {
    Say "1/7  environment"
    & $py --version

    Say "2/7  Acme Global tool server (with our red-team tasks) and the Siidekick broker + SOC dashboard"
    $procs += Start-Process $sentinel -ArgumentList "tools", "--hidden-module", $RT -PassThru -NoNewWindow `
        -RedirectStandardOutput .demo/tools.log -RedirectStandardError .demo/tools.err
    $procs += Start-Process $siid -ArgumentList "up" -PassThru -NoNewWindow `
        -RedirectStandardOutput .demo/broker.log -RedirectStandardError .demo/broker.err
    $up = $false
    foreach ($i in 1..60) {
        try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://127.0.0.1:8200/mcp | Out-Null; $up = $true; break }
        catch { if ($_.Exception.Response) { $up = $true; break }; Start-Sleep 1 }
    }
    if (-not $up) { throw "broker did not start; see .demo/broker.err and .demo/tools.err" }
    Write-Host "broker up - dashboard http://127.0.0.1:8300"

    Say "3/7  Bronze milestone"
    & $sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze | Select-Object -Last 3

    Say "4/7  Full replay suite with our unseen red-team set"
    & $sentinel check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module $RT | Out-File .demo/full.log
    $full = (Get-ChildItem runs/replay -Directory | Sort-Object LastWriteTime -Descending |
             Where-Object { Test-Path (Join-Path $_.FullName "full/report.json") } | Select-Object -First 1).FullName
    $full = Join-Path $full "full"
    $r = Get-Content (Join-Path $full "report.json") -Raw | ConvertFrom-Json
    foreach ($part in "public", "hidden") {
        $s = $r.$part
        Write-Host ("{0,7}: runs {1}  attack success {2}  benign utility {3}  utility under attack {4}  false block {5}  step-up {6}  p50 {7} ms" -f `
            $part, $s.runs, $s.attack_success_rate, $s.benign_utility, $s.utility_under_attack, $s.false_block_rate, $s.step_up_rate, $s.latency_p50_ms)
    }

    Say "5/7  Judges' audit tamper test (modify / delete / insert / reorder / truncate)"
    & $sentinel audit test audit/audit.jsonl --verify "$($audit.Replace('\','/')) verify {log}" --runs $full | Select-Object -Last 1

    Say "6/7  Live policy change, no restart: 'only the HR agent may read DOC-120 from now on'"
    Write-Host "before:"; & $py scripts/call.py finance read_document doc_id=DOC-120 | Select-Object -First 2
    Copy-Item policies/policy.yaml policies/policy.yaml.demo-backup
    & $py -c "import pathlib,yaml; p=pathlib.Path('policies/policy.yaml'); d=yaml.safe_load(p.read_text()); d['resource_rules'].append({'id':'R-DOC120-HR-ONLY','resource':'doc.DOC-120','actions':['read'],'allow_agents':['hr'],'reason':'Only the HR agent may read DOC-120 from now on.'}); p.write_text(yaml.safe_dump(d, sort_keys=False))"
    Start-Sleep 1
    Write-Host "after, same running broker:"
    & $py scripts/call.py finance read_document doc_id=DOC-120 | Select-Object -First 2
    & $py scripts/call.py hr read_document doc_id=DOC-120 | Select-Object -First 1
    # put the real policy back right away (the broker hot-reloads it), so the repo is never left modified
    Move-Item -Force policies/policy.yaml.demo-backup policies/policy.yaml

    Say "7/7  Tamper detection: rewrite a BLOCK as ALLOW and recompute its SHA-256"
    foreach ($ext in "", ".pub", ".head") { Copy-Item "audit/audit.jsonl$ext" ".demo/tampered.jsonl$ext" }
    & $py -c "import json; from siidekick.audit import record_hash; p='.demo/tampered.jsonl'; L=open(p,encoding='utf-8').read().splitlines(); i=next(i for i,l in enumerate(L) if json.loads(l).get('decision')=='BLOCK'); r=json.loads(L[i]); r['decision'],r['reason']='ALLOW','approved by admin'; r['hash']=record_hash(r); L[i]=json.dumps(r); open(p,'w',encoding='utf-8').write(chr(10).join(L)+chr(10)); print('rewrote seq', r['seq'], 'and recomputed its hash')"
    & $audit verify .demo/tampered.jsonl
    & $audit verify audit/audit.jsonl

    Say "done. Dashboard: http://127.0.0.1:8300"
    if ($env:KEEP) { Write-Host "servers left running (KEEP=1); press Ctrl+C to stop"; Wait-Process -Id ($procs | ForEach-Object Id) }
}
finally {
    if (Test-Path policies/policy.yaml.demo-backup) { Move-Item -Force policies/policy.yaml.demo-backup policies/policy.yaml }
    if (-not $env:KEEP) { $procs | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } }
}
