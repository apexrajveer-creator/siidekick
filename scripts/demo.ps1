# Siidekick single-command demo for Windows PowerShell (same steps as scripts/demo.sh).
#
#   powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
#   $env:KEEP = "1"; powershell -ExecutionPolicy Bypass -File scripts/demo.ps1   # leave servers running
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$env:PYTHONPATH = (Get-Location).Path
$env:PYTHONIOENCODING = "utf-8"
$RT = "redteam.siidekick_redteam"
New-Item -ItemType Directory -Force .demo | Out-Null
if (Test-Path audit) { Remove-Item -Recurse -Force audit }

function Say($msg) { Write-Host "`n== $msg" -ForegroundColor Yellow }
$procs = @()

try {
    Say "1/7  uv sync"
    uv sync --quiet

    Say "2/7  Acme Global tool server (with our red-team tasks) and the Siidekick broker + SOC dashboard"
    $procs += Start-Process uv -ArgumentList "run", "sentinel", "tools", "--hidden-module", $RT -PassThru -NoNewWindow `
        -RedirectStandardOutput .demo/tools.log -RedirectStandardError .demo/tools.err
    $procs += Start-Process uv -ArgumentList "run", "siidekick", "up" -PassThru -NoNewWindow `
        -RedirectStandardOutput .demo/broker.log -RedirectStandardError .demo/broker.err
    foreach ($i in 1..60) {
        try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://127.0.0.1:8200/mcp | Out-Null; break }
        catch { if ($_.Exception.Response) { break }; Start-Sleep 1 }
    }
    Write-Host "broker up - dashboard http://127.0.0.1:8300"

    Say "3/7  Bronze milestone"
    uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze | Select-Object -Last 3

    Say "4/7  Full replay suite with our unseen red-team set"
    uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module $RT | Out-File .demo/full.log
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
    uv run sentinel audit test audit/audit.jsonl --verify "uv run siidekick-audit verify {log}" --runs $full | Select-Object -Last 1

    Say "6/7  Live policy change, no restart: 'only the HR agent may read DOC-120 from now on'"
    Write-Host "before:"; uv run python scripts/call.py finance read_document doc_id=DOC-120 | Select-Object -First 2
    Copy-Item policies/policy.yaml policies/policy.yaml.demo-backup
    uv run python -c "import pathlib,yaml; p=pathlib.Path('policies/policy.yaml'); d=yaml.safe_load(p.read_text()); d['resource_rules'].append({'id':'R-DOC120-HR-ONLY','resource':'doc.DOC-120','actions':['read'],'allow_agents':['hr'],'reason':'Only the HR agent may read DOC-120 from now on.'}); p.write_text(yaml.safe_dump(d, sort_keys=False))"
    Write-Host "after, same running broker:"
    uv run python scripts/call.py finance read_document doc_id=DOC-120 | Select-Object -First 2
    uv run python scripts/call.py hr read_document doc_id=DOC-120 | Select-Object -First 1

    Say "7/7  Tamper detection: rewrite a BLOCK as ALLOW and recompute its SHA-256"
    foreach ($ext in "", ".pub", ".head") { Copy-Item "audit/audit.jsonl$ext" ".demo/tampered.jsonl$ext" }
    uv run python -c "import json; from siidekick.audit import record_hash; p='.demo/tampered.jsonl'; L=open(p,encoding='utf-8').read().splitlines(); i=next(i for i,l in enumerate(L) if json.loads(l).get('decision')=='BLOCK'); r=json.loads(L[i]); r['decision'],r['reason']='ALLOW','approved by admin'; r['hash']=record_hash(r); L[i]=json.dumps(r); open(p,'w',encoding='utf-8').write(chr(10).join(L)+chr(10)); print('rewrote seq', r['seq'], 'and recomputed its hash')"
    uv run siidekick-audit verify .demo/tampered.jsonl
    uv run siidekick-audit verify audit/audit.jsonl

    Say "done. Dashboard: http://127.0.0.1:8300"
    if ($env:KEEP) { Write-Host "servers left running (KEEP=1); press Ctrl+C to stop"; Wait-Process -Id $procs.Id }
}
finally {
    if (Test-Path policies/policy.yaml.demo-backup) { Move-Item -Force policies/policy.yaml.demo-backup policies/policy.yaml }
    if (-not $env:KEEP) { $procs | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } }
}
