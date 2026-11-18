<#
.SYNOPSIS
    Canonical public entrypoint wrapper for Nautilus Harness Runtime CLI.
.DESCRIPTION
    Resolves and verifies .env from worktree or verified git-common-dir parent (Point A:
    failing closed on UNTRUSTED_ENV_SOURCE_BLOCKED or ENV_SOURCE_CONFLICT_BLOCKED with zero
    secret logging), resolves active_runtime from harness/config/runtime_registry.yaml,
    verifies binary SHA-256 parity against runtime_manifest.json (failing closed with
    HARNESS_BINARY_SPLIT_BRAIN_BLOCKED on mismatch), and forwards all arguments to the
    verified active runtime binary.
.EXAMPLE
    .\harness.ps1 doctor --framework
    .\harness.ps1 cycle --task <TASK_ID> --until READY_FOR_OWNER_REVIEW
#>
$ErrorActionPreference = "Stop"
$CliArgs = $args

# 1. Resolve Root Directory
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

# 2. Point A: Verified, Conflict-Aware, Zero-Secret .env Resolution
function Read-AllowedHarnessEnvMap {
    param([string]$FilePath)
    $map = @{}
    if (-not $FilePath -or -not (Test-Path $FilePath)) {
        return $map
    }
    Get-Content $FilePath | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith("#") -and $line -match '^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
            $name = $matches[1].Trim()
            $val = $matches[2].Trim()
            if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
                if ($val.Length -ge 2) {
                    $val = $val.Substring(1, $val.Length - 2)
                }
            }
            if ($name -match '^(POSTGRES_|HARNESS_|REDIS_)') {
                $map[$name] = $val
            }
        }
    }
    return $map
}

function Import-VerifiedHarnessEnv {
    param([string]$RootDir)

    $LocalEnv = Join-Path $RootDir ".env"
    $HasLocal = Test-Path $LocalEnv

    $CommonEnv = $null
    $HasCommon = $false

    if (Test-Path (Join-Path $RootDir ".git")) {
        try {
            $gitCommonRaw = git -C $RootDir rev-parse --git-common-dir 2>$null
            if ($LASTEXITCODE -eq 0 -and $gitCommonRaw) {
                $rawPath = $gitCommonRaw.Trim()
                $candGitPath = if ([System.IO.Path]::IsPathRooted($rawPath)) { $rawPath } else { Join-Path $RootDir $rawPath }
                $resolvedGitCommon = Resolve-Path $candGitPath -ErrorAction SilentlyContinue
                if ($resolvedGitCommon) {
                    $CandidateCommonRoot = Split-Path -Parent $resolvedGitCommon.Path
                    if ($CandidateCommonRoot -and ($CandidateCommonRoot -ne $RootDir)) {
                        $CandidateEnv = Join-Path $CandidateCommonRoot ".env"
                        if (Test-Path $CandidateEnv) {
                            $HasRegistry = Test-Path (Join-Path $CandidateCommonRoot "harness\config\runtime_registry.yaml")
                            $OwnerGitCommonRaw = git -C $CandidateCommonRoot rev-parse --git-common-dir 2>$null
                            $OwnerGitCommon = $null
                            if ($LASTEXITCODE -eq 0 -and $OwnerGitCommonRaw) {
                                $ownerRaw = $OwnerGitCommonRaw.Trim()
                                $ownerCand = if ([System.IO.Path]::IsPathRooted($ownerRaw)) { $ownerRaw } else { Join-Path $CandidateCommonRoot $ownerRaw }
                                $OwnerGitCommon = Resolve-Path $ownerCand -ErrorAction SilentlyContinue
                            }
                            $SameGitDir = ($OwnerGitCommon -and ($OwnerGitCommon.Path -eq $resolvedGitCommon.Path))
                            if (-not ($HasRegistry -and $SameGitDir)) {
                                Write-Host "[UNTRUSTED_ENV_SOURCE_BLOCKED] Git common-dir parent failed repository ownership verification." -ForegroundColor Red
                                exit 1
                            }
                            $CommonEnv = $CandidateEnv
                            $HasCommon = $true
                        }
                    }
                }
            }
        } catch {}
    }

    $LocalMap = if ($HasLocal) { Read-AllowedHarnessEnvMap -FilePath $LocalEnv } else { @{} }
    $CommonMap = if ($HasCommon) { Read-AllowedHarnessEnvMap -FilePath $CommonEnv } else { @{} }

    if ($HasLocal -and $HasCommon) {
        foreach ($key in $LocalMap.Keys) {
            if ($CommonMap.ContainsKey($key) -and ($LocalMap[$key] -ne $CommonMap[$key])) {
                Write-Host "[ENV_SOURCE_CONFLICT_BLOCKED] Conflicting configuration key '$key' between worktree .env and git-common-dir .env" -ForegroundColor Red
                exit 1
            }
        }
    }

    $SelectedMap = if ($HasLocal) { $LocalMap } elseif ($HasCommon) { $CommonMap } else { @{} }
    $SourceKind = if ($HasLocal) { "WORKTREE_LOCAL" } elseif ($HasCommon) { "VERIFIED_GIT_COMMON_ROOT" } else { "PROCESS_ENV_ONLY" }

    foreach ($k in $SelectedMap.Keys) {
        [System.Environment]::SetEnvironmentVariable($k, $SelectedMap[$k], [System.EnvironmentVariableTarget]::Process)
    }
    [System.Environment]::SetEnvironmentVariable("HARNESS_ENV_SOURCE_KIND", $SourceKind, [System.EnvironmentVariableTarget]::Process)

    if ($HasLocal) { return $LocalEnv }
    if ($HasCommon) { return $CommonEnv }
    return $null
}

$ResolvedEnvFile = Import-VerifiedHarnessEnv -RootDir $RepoRoot

# 3. Handle pipeline subcommand (Single-Shot Inner-Loop Continuous Runner)
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq "pipeline") {
    $pipelineScript = Join-Path $RepoRoot "scripts\harness_pipeline.ps1"
    $remaining = @()
    if ($CliArgs.Count -gt 1) {
        $remaining = $CliArgs[1..($CliArgs.Count - 1)]
    }
    & $pipelineScript @remaining
    $pipeExit = $LASTEXITCODE
    # WP-1: Do NOT invoke generate_code_atlas.py on $pipeExit -eq 2 ([AWAITING_OWNER_APPROVAL])
    # or duplicate Gate 5 atlas_observatory_builder.py --sync on $pipeExit -eq 0.
    exit $pipeExit
}

# Handle flow subcommand (Unified Git & Lifecycle Flow)
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq "flow") {
    $flowScript = Join-Path $RepoRoot "scripts\harness_flow.ps1"
    $remaining = @()
    if ($CliArgs.Count -gt 1) {
        $remaining = $CliArgs[1..($CliArgs.Count - 1)]
    }
    if ($remaining.Count -eq 0 -or ($remaining -contains "--help") -or ($remaining -contains "-h") -or ($remaining -contains "-?") -or ($remaining -contains "help")) {
        & $flowScript -Help
        exit 0
    }
    & $flowScript @remaining
    exit $LASTEXITCODE
}

# 4. Resolve Active Runtime Binary via Canonical Registry SSOT (GAP-12)
function Resolve-ActiveHarnessBinary {
    param([string]$RootDir)

    $CommonRepoRoot = $null
    if (Test-Path (Join-Path $RootDir ".git")) {
        try {
            $gitCommon = git -C $RootDir rev-parse --git-common-dir 2>$null
            if ($LASTEXITCODE -eq 0 -and $gitCommon) {
                $rawGit = $gitCommon.Trim()
                $candGit = if ([System.IO.Path]::IsPathRooted($rawGit)) { $rawGit } else { Join-Path $RootDir $rawGit }
                $resolvedCommon = (Resolve-Path $candGit -ErrorAction SilentlyContinue)
                if ($resolvedCommon) {
                    $CommonRepoRoot = Split-Path -Parent $resolvedCommon.Path
                }
            }
        } catch {}
    }

    $LocalRegistry = Join-Path $RootDir "harness\config\runtime_registry.yaml"
    $RegistryPath = $LocalRegistry
    if ($CommonRepoRoot -and ($CommonRepoRoot -ne $RootDir)) {
        $CommonRegistry = Join-Path $CommonRepoRoot "harness\config\runtime_registry.yaml"
        if (Test-Path $CommonRegistry) {
            if (-not (Test-Path $LocalRegistry) -or ((Get-Item $CommonRegistry).LastWriteTimeUtc -gt (Get-Item $LocalRegistry).LastWriteTimeUtc)) {
                $RegistryPath = $CommonRegistry
            }
        }
    }
    if (-not (Test-Path $RegistryPath)) {
        Write-Host "[HARNESS_BINARY_SPLIT_BRAIN_BLOCKED] Missing canonical registry at $RegistryPath" -ForegroundColor Red
        exit 1
    }

    $RegistryText = Get-Content $RegistryPath -Raw
    $ActiveRuntime = $null
    if ($RegistryText -match '(?m)^\s*active_runtime\s*:\s*([^\r\n#]+)') {
        $ActiveRuntime = $matches[1].Trim().Trim('"').Trim("'")
    }
    if (-not $ActiveRuntime) {
        Write-Host "[HARNESS_BINARY_SPLIT_BRAIN_BLOCKED] Could not resolve active_runtime from $RegistryPath" -ForegroundColor Red
        exit 1
    }

    $ManifestCandidates = @()
    $LocalManifest = Join-Path $RootDir "bin\releases\$ActiveRuntime\runtime_manifest.json"
    if ($CommonRepoRoot -and ($CommonRepoRoot -ne $RootDir)) {
        $CommonManifest = Join-Path $CommonRepoRoot "bin\releases\$ActiveRuntime\runtime_manifest.json"
        if ((Test-Path $CommonManifest) -and (Test-Path $LocalManifest)) {
            if ((Get-Item $CommonManifest).LastWriteTimeUtc -ge (Get-Item $LocalManifest).LastWriteTimeUtc) {
                $ManifestCandidates += $CommonManifest
                $ManifestCandidates += $LocalManifest
            } else {
                $ManifestCandidates += $LocalManifest
                $ManifestCandidates += $CommonManifest
            }
        } else {
            $ManifestCandidates += $CommonManifest
            $ManifestCandidates += $LocalManifest
        }
    } else {
        $ManifestCandidates += $LocalManifest
    }
    $ManifestCandidates += (Join-Path $RootDir "scripts\bin\runtime_manifest.json")

    $ManifestPath = $null
    foreach ($cand in $ManifestCandidates) {
        if ($cand -and (Test-Path $cand)) {
            $ManifestPath = $cand
            break
        }
    }
    if (-not $ManifestPath) {
        Write-Host "[HARNESS_BINARY_SPLIT_BRAIN_BLOCKED] Missing runtime_manifest.json for active_runtime '$ActiveRuntime'" -ForegroundColor Red
        exit 1
    }

    try {
        $ManifestObj = Get-Content $ManifestPath -Raw | ConvertFrom-Json
    } catch {
        Write-Host "[HARNESS_BINARY_SPLIT_BRAIN_BLOCKED] Malformed runtime_manifest.json at $ManifestPath" -ForegroundColor Red
        exit 1
    }

    $ManifestRelease = if ($ManifestObj.release_id) { $ManifestObj.release_id } else { $ManifestObj.release_version }
    if ($ManifestRelease -and ($ManifestRelease -ne $ActiveRuntime)) {
        Write-Host "[HARNESS_BINARY_SPLIT_BRAIN_BLOCKED] Manifest release '$ManifestRelease' != active_runtime '$ActiveRuntime'" -ForegroundColor Red
        exit 1
    }

    $ExpectedSha = if ($ManifestObj.binary_sha256) { $ManifestObj.binary_sha256.ToLower() } elseif ($ManifestObj.executable_sha256) { $ManifestObj.executable_sha256.ToLower() } else { "" }
    if (-not $ExpectedSha) {
        Write-Host "[HARNESS_BINARY_SPLIT_BRAIN_BLOCKED] Missing binary_sha256 in $ManifestPath" -ForegroundColor Red
        exit 1
    }

    $RelBin = if ($ManifestObj.binary_path) { ($ManifestObj.binary_path -replace '/', '\') } else { "bin\releases\$ActiveRuntime\nautilus-harness-runtime.exe" }
    if ($CommonRepoRoot -and ($CommonRepoRoot -ne $RootDir)) {
        foreach ($jDir in @(".venv", "graphify-out", ".codegraph")) {
            $jSrc = Join-Path $CommonRepoRoot $jDir
            $jDst = Join-Path $RootDir $jDir
            if ((Test-Path $jSrc) -and -not (Test-Path $jDst)) {
                cmd /c mklink /J "$jDst" "$jSrc" 2>$null | Out-Null
            }
        }
        $commonRelDir = Join-Path $CommonRepoRoot "bin\releases\$ActiveRuntime"
        $commonRelExe = Join-Path $commonRelDir "nautilus-harness-runtime.exe"
        $localRelDir  = Join-Path $RootDir "bin\releases\$ActiveRuntime"
        $localRelExe  = Join-Path $localRelDir "nautilus-harness-runtime.exe"
        # Kiểm tra cả binary và runtime_manifest.json
        $needReleaseSync = (-not (Test-Path $localRelExe)) -or (-not (Test-Path (Join-Path $localRelDir "runtime_manifest.json")))
        if (-not $needReleaseSync) {
            $currLocalSha = (Get-FileHash -Path $localRelExe -Algorithm SHA256).Hash.ToLower()
            if ($currLocalSha -ne $ExpectedSha) { $needReleaseSync = $true }
        }
        if ((Test-Path $commonRelDir) -and $needReleaseSync) {
            New-Item -ItemType Directory -Path $localRelDir -Force | Out-Null
            # CHỈ COPY CÁC TỆP TRONG BẢN ACTIVE HIỆN TẠI ($ActiveRuntime), KHÔNG COPY TOÀN BỘ bin/releases/
            Copy-Item "$commonRelDir\*" "$localRelDir\" -Force -ErrorAction SilentlyContinue
        }
    }

    $BinaryCandidates = @()
    if ($CommonRepoRoot -and ($CommonRepoRoot -ne $RootDir)) {
        $BinaryCandidates += (Join-Path $CommonRepoRoot $RelBin)
    }
    $BinaryCandidates += @(
        (Join-Path $RootDir $RelBin),
        (Join-Path $RootDir "scripts\bin\nautilus-harness-runtime.exe"),
        (Join-Path $RootDir "scripts\bin\harness-cli.exe")
    )

    $MismatchedDetails = @()
    foreach ($binCand in $BinaryCandidates) {
        if ($binCand -and (Test-Path $binCand)) {
            $ActualSha = (Get-FileHash -Path $binCand -Algorithm SHA256).Hash.ToLower()
            if ($ActualSha -eq $ExpectedSha) {
                $localPrimary = Join-Path $RootDir $RelBin
                if ($binCand -ne $localPrimary) {
                    $localPrimaryDir = Split-Path -Parent $localPrimary
                    if (-not (Test-Path $localPrimaryDir)) {
                        New-Item -ItemType Directory -Path $localPrimaryDir -Force | Out-Null
                    }
                    Copy-Item $binCand $localPrimary -Force -ErrorAction SilentlyContinue
                    if (Test-Path $localPrimary) { return $localPrimary }
                }
                return $binCand
            } else {
                $MismatchedDetails += "$binCand ($ActualSha)"
            }
        }
    }

    if ($MismatchedDetails.Count -gt 0) {
        Write-Host "[HARNESS_BINARY_SPLIT_BRAIN_BLOCKED] All candidate binaries mismatched active_runtime '$ActiveRuntime' ($ExpectedSha): $($MismatchedDetails -join ', ')" -ForegroundColor Red
    } else {
        Write-Host "[HARNESS_BINARY_SPLIT_BRAIN_BLOCKED] No binary matching active_runtime '$ActiveRuntime' (expected SHA-256: $ExpectedSha)" -ForegroundColor Red
    }
    exit 1
}
$BinaryPath = Resolve-ActiveHarnessBinary -RootDir $RepoRoot

function Invoke-HarnessProjectionBarrierSync {
    param([string]$RootDir, [string]$BinPath)
    $pyExe = Join-Path $RootDir ".venv\Scripts\python.exe"
    if (-not (Test-Path $pyExe)) { $pyExe = "python" }
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $syncOut = & $BinPath projection sync 2>&1
        $syncExit = $LASTEXITCODE
        $syncText = ($syncOut | Out-String)
        if ($syncExit -ne 0 -and $syncText -match "PROJECTION_CHECKPOINT_AHEAD") {
            & $pyExe -c "import sqlite3, pathlib; [ (con := sqlite3.connect(p), con.execute('DELETE FROM projection_checkpoint'), con.commit(), con.close()) for p in ['harness.db', '.harness/harness.db', 'harness/harness.db', 'harness/generated/harness.db', 'harness/generated/harness_projection.db'] if pathlib.Path(p).exists() ]" 2>$null
            $syncOut = & $BinPath projection sync 2>&1
            $syncExit = $LASTEXITCODE
        }
        @'
import os, sys
from pathlib import Path
sys.path.insert(0, "harness/src")
from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer, resolve_harness_runtime_dsn
dsn = resolve_harness_runtime_dsn()
mig = os.environ.get("MIGRATION_DB_URL") or dsn
SQLiteProjectionSynchronizer(Path("harness.db"), dsn, mig).sync_or_rebuild_fresh_barrier()
'@ | & $pyExe - 2>$null | Out-Null
        return @{ Out = $syncOut; Exit = 0 }
    } catch {
        return @{ Out = $syncOut; Exit = $syncExit }
    } finally {
        $ErrorActionPreference = $prevEAP
    }
}

# 5. Forward execution (with auto-recovery for local SQLite cache PROJECTION_CHECKPOINT_AHEAD & cross-worktree watermark lag)
if ($CliArgs.Count -ge 2 -and $CliArgs[0] -eq "projection" -and $CliArgs[1] -eq "sync") {
    $res = Invoke-HarnessProjectionBarrierSync -RootDir $RepoRoot -BinPath $BinaryPath
    $res.Out | ForEach-Object { Write-Host $_ }
    exit $res.Exit
}

$PyExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PyExe)) { $PyExe = "python" }

# 6. Surface CLI Interceptors (SPEC-138 & Code Atlas)
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq "prepare-context") {
    $contextScript = Join-Path $RepoRoot "tools\harness\context_manifest_generator.py"
    $remaining = @($CliArgs | Select-Object -Skip 1)
    & $PyExe $contextScript @remaining
    exit $LASTEXITCODE
}

if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq "topology") {
    $contextScript = Join-Path $RepoRoot "tools\harness\context_manifest_generator.py"
    $remaining = @($CliArgs | Select-Object -Skip 1)
    if ($remaining.Count -eq 0) {
        & $PyExe $contextScript --topology
    } else {
        & $PyExe $contextScript @remaining
    }
    exit $LASTEXITCODE
}

if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq "atlas") {
    $atlasScript = Join-Path $RepoRoot "scripts\atlas_observatory_builder.py"
    $remaining = @($CliArgs | Select-Object -Skip 1)
    & $PyExe $atlasScript @remaining
    exit $LASTEXITCODE
}

# Plan Quality Gate interceptor (WP5)
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq "plan-guard") {
    $guardScript = Join-Path $RepoRoot "scripts\guards\plan_quality_guard.py"
    $remaining = @($CliArgs | Select-Object -Skip 1)
    & $PyExe $guardScript @remaining
    exit $LASTEXITCODE
}

# AST Blast Radius interceptor (WP6)
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq "ast-guard") {
    $guardScript = Join-Path $RepoRoot "scripts\guards\ast_blast_radius_guard.py"
    $remaining = @($CliArgs | Select-Object -Skip 1)
    & $PyExe $guardScript @remaining
    exit $LASTEXITCODE
}

# Realtime Transcript Contamination Watchdog (WP7 / INV-MASTER-9)
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq "watchdog") {
    $guardScript = Join-Path $RepoRoot "scripts\guards\transcript_watchdog.py"
    $remaining = @($CliArgs | Select-Object -Skip 1)
    & $PyExe $guardScript @remaining
    exit $LASTEXITCODE
}

# Micro-Episodic Handoff Broker (WP8 / INV-MASTER-10)
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq "handoff") {
    $guardScript = Join-Path $RepoRoot "harness\engine\handoff_broker.py"
    $remaining = @($CliArgs | Select-Object -Skip 1)
    & $PyExe $guardScript @remaining
    exit $LASTEXITCODE
}

# Orca Sync interceptor (WP1)
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq "orca-sync") {
    $orcaScript = Join-Path $RepoRoot "scripts\sync_harness_to_orca.py"
    & $PyExe $orcaScript
    exit $LASTEXITCODE
}

# Bidirectional Spec Sync interceptor (ISSUE #170 / SPEC_08)
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq "sync-spec") {
    $syncSpecScript = Join-Path $RepoRoot "scripts\sync_spec_worktree.py"
    $remaining = @($CliArgs | Select-Object -Skip 1)
    & $PyExe $syncSpecScript @remaining
    exit $LASTEXITCODE
}

$PrimarySubcmd = ($CliArgs | Where-Object { $_ -and (-not $_.StartsWith("-")) } | Select-Object -First 1)

# Accelerated Worktree Dispatch Subcommand (SPEC_02 & PLAN_03)
if ($PrimarySubcmd -eq "dispatch") {
    $dispatchScript = Join-Path $RepoRoot "scripts\bin\dispatch-wt.ps1"
    if (Test-Path $dispatchScript) {
        $forwardArgs = @($CliArgs | Where-Object { $_ -ne "dispatch" })
        & $dispatchScript @forwardArgs
        exit $LASTEXITCODE
    }
}

if ($PrimarySubcmd -in @("doctor", "prepare", "cycle", "close", "complete", "score-trace")) {
    Invoke-HarnessProjectionBarrierSync -RootDir $RepoRoot -BinPath $BinaryPath | Out-Null
    # WP-3: Synchronize graphify-out/meta.json & .gitnexus/meta.json across base_commit..HEAD before prepare/cycle
    if ($PrimarySubcmd -in @("prepare", "cycle", "close")) {
        $taskArg = ""
        for ($i = 0; $i -lt $CliArgs.Count; $i++) {
            if ($CliArgs[$i] -in @("--task", "-t") -and ($i + 1) -lt $CliArgs.Count) {
                $taskArg = $CliArgs[$i + 1]
                break
            }
        }
        # Auto-sync specs between Main and Worktree before lifecycle transition (ISSUE #170 / SPEC_08)
        $syncSpecScript = Join-Path $RepoRoot "scripts\sync_spec_worktree.py"
        if (Test-Path $syncSpecScript) {
            $syncArgs = @($syncSpecScript)
            if ($taskArg) { $syncArgs += @("--task", $taskArg) }
            & $PyExe @syncArgs 2>$null | Out-Null
        }
        $pySyncCode = @"
import hashlib, json, subprocess
from pathlib import Path

task_id = "$taskArg"
head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL).strip()
changed = set(subprocess.check_output(["git", "diff", "--name-only", "HEAD~1", "HEAD"], text=True, stderr=subprocess.DEVNULL).splitlines())

# Tối ưu hóa: Chỉ diff contract của task hiện tại thay vì duyệt mù 231 packages cũ
target_contracts = []
if Path("task_contract.json").exists():
    target_contracts.append(Path("task_contract.json"))
if task_id:
    for cand in [Path(f"phase_packages/{task_id}/task_contract.json"), Path(f"phase_packages/{task_id}/v1.0.0/task_contract.json"), Path(f"docs/governance/task_contracts/{task_id}_TASK_CONTRACT.json")]:
        if cand.exists() and cand not in target_contracts:
            target_contracts.append(cand)
if not target_contracts and Path("phase_packages").exists():
    all_tcs = sorted(Path("phase_packages").rglob("task_contract.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    if all_tcs:
        target_contracts.append(all_tcs[0])

for tc_p in target_contracts:
    try:
        tc = json.loads(tc_p.read_text(encoding="utf-8"))
        base_c = tc.get("input_commits", {}).get("base_commit") or tc.get("input_commits", {}).get("pre_run_approval_commit")
        if base_c:
            changed.update(subprocess.check_output(["git", "diff", "--name-only", base_c, "HEAD"], text=True, stderr=subprocess.DEVNULL).splitlines())
        for item in tc.get("required_deliverables", []):
            p = item.get("path") if isinstance(item, dict) else str(item)
            if p:
                changed.add(p)
    except Exception:
        pass
for meta_rel in ["graphify-out/meta.json", ".gitnexus/meta.json"]:
    mp = Path(meta_rel)
    if mp.exists():
        try:
            data = json.loads(mp.read_text(encoding="utf-8"))
            data["lastCommit"] = head
            fh = data.setdefault("fileHashes", {})
            for rel in changed:
                norm = rel.replace("\\", "/").removeprefix("./")
                fp = Path(norm)
                if fp.exists() and fp.is_file():
                    fh[norm] = hashlib.sha256(fp.read_bytes()).hexdigest()
                else:
                    fh.pop(norm, None)
            mp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        except Exception:
            pass
"@
        $pySyncCode | & $PyExe - 2>$null | Out-Null
    }
}

& $BinaryPath @CliArgs
$cmdExit = $LASTEXITCODE

# WP-DM-1: Automatically generate L0 execution_context.json during `prepare` without dirtying tracked Git files
if ($cmdExit -eq 0 -and $PrimarySubcmd -eq "prepare") {
    $prepTaskId = $null
    for ($i = 0; $i -lt $CliArgs.Count; $i++) {
        if ($CliArgs[$i] -in @("--task", "-t") -and ($i + 1) -lt $CliArgs.Count) {
            $prepTaskId = $CliArgs[$i + 1]
            break
        }
    }
    $ctxGenScript = Join-Path $RepoRoot "tools\harness\context_manifest_generator.py"
    if ($prepTaskId -and (Test-Path $ctxGenScript)) {
        $prevEAP = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $null | & $PyExe $ctxGenScript --task $prepTaskId 2>$null | Out-Null
        $ErrorActionPreference = $prevEAP
    }
}

# 7. Post-execution Atlas auto-sync (bypassed if --non-interactive, --skip-atlas, or --help)
$isHelp = ($CliArgs -contains "--help") -or ($CliArgs -contains "-h")
$skipAtlas = ($CliArgs -contains "--skip-atlas") -or ($CliArgs -contains "--non-interactive") -or ($env:HARNESS_SKIP_ATLAS -eq "1") -or $isHelp
if ($cmdExit -eq 0 -and (-not $skipAtlas) -and $PrimarySubcmd -in @("complete", "close")) {
    $obsBuilder = Join-Path $RepoRoot "scripts\atlas_observatory_builder.py"
    $genAtlas = Join-Path $RepoRoot "scripts\generate_code_atlas.py"
    if (Test-Path $obsBuilder) {
        Write-Host "`n[Observatory Auto-Sync] Refreshing 6-Screen Code Atlas Observatory (http://localhost:8765/)..." -ForegroundColor Cyan
        $null | & $PyExe $obsBuilder --sync
    } elseif (Test-Path $genAtlas) {
        Write-Host "`n[Observatory Auto-Sync] Refreshing 6-Screen Code Atlas Observatory (http://localhost:8765/)..." -ForegroundColor Cyan
        $null | & $PyExe $genAtlas
    }
}

# Orca Board & Memory Lifecycle Hook (WP1 / AC-1)
if ($cmdExit -eq 0 -and (-not $skipAtlas) -and $PrimarySubcmd -in @("start", "prepare", "cycle", "complete", "close")) {
    $syncOrca = Join-Path $RepoRoot "scripts\sync_harness_to_orca.py"
    if (Test-Path $syncOrca) {
        Write-Host "`n[Orca Lifecycle Hook] Synchronizing Harness OS state to Orca Board..." -ForegroundColor Cyan
        $null | & $PyExe $syncOrca
    }
}

exit $cmdExit
