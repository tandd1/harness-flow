<#
.SYNOPSIS
    Unified End-to-End Git & Task Workflow Runner for Nautilus Harness OS.
.DESCRIPTION
    Integrates Auto-Pull Preflight, 3-Tier Triage (Main / In-Place / Worktree),
    Story bootstrap, contract specification, 4-tier worktree slicing, Task State Card emission,
    and automated teardown/closure via pipeline.
.EXAMPLE
    # Start a feature task in isolated worktree
    .\harness.cmd flow --issue 102 --title "Add telemetry metric" --risk-lane normal

    # Fast-track documentation / typo edit on main
    .\harness.cmd flow --issue 103 --title "Update README" --risk-lane tiny

    # Finish and close an existing task
    .\harness.cmd flow --finish --task story-auto-20261107-issue-102-xxx
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)][Alias("i", "issue-id")][string]$Issue,
    [Parameter(Mandatory=$false)][Alias("t")][string]$Title,
    [Parameter(Mandatory=$false)][Alias("lane")][ValidateSet("tiny", "normal", "high_risk")][string]$RiskLane = "normal",
    [Parameter(Mandatory=$false)][Alias("obj")][string]$Objective,
    [Parameter(Mandatory=$false)][Alias("task")][string]$TaskId,
    [Parameter(Mandatory=$false)][switch]$Finish = $false,
    [Parameter(Mandatory=$false)][switch]$InPlace = $false,
    [Parameter(Mandatory=$false)][switch]$AutoStash = $false,
    [Parameter(Mandatory=$false)][switch]$Pipeline = $false,
    [Parameter(Mandatory=$false)][Alias("h")][switch]$Help = $false
)

$ErrorActionPreference = "Stop"
$IssueId = $Issue

# Show Help if requested or no arguments
if ($Help -or $args -contains "-h" -or $args -contains "--help" -or (-not $IssueId -and -not $TaskId -and -not $Title)) {
    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host "  Nautilus Harness OS: Unified Git & Lifecycle Flow      " -ForegroundColor Cyan
    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host "Usage:" -ForegroundColor Yellow
    Write-Host "  1. Start a new Task / Flow:" -ForegroundColor White
    Write-Host "     .\harness.cmd flow --issue <ID> --title `"<TITLE>`" [--risk-lane <tiny|normal|high_risk>] [--objective `"<OBJ>`"] [-InPlace] [-AutoStash] [-Pipeline]"
    Write-Host "  2. Finish / Seal an active Task:" -ForegroundColor White
    Write-Host "     .\harness.cmd flow --finish --task <TASK_ID> [-IssueId <ISSUE_ID>] [-InPlace]"
    Write-Host "`nTriage Tiers:" -ForegroundColor Yellow
    Write-Host "  --risk-lane tiny      : Tier 1 Fast-Track directly on main (docs, typos, rules)"
    Write-Host "  --risk-lane normal    : Tier 3 Isolated Worktree (features, scripts, hotfixes)"
    Write-Host "  --risk-lane high_risk : Tier 3 Isolated Worktree (binary builds, schema mutations)"
    exit 0
}

# 1. Resolve Root Directory
$ScriptRepoRoot = (Get-Item $PSScriptRoot).Parent.FullName
$RepoRoot = $ScriptRepoRoot
Set-Location $RepoRoot
try {
    $gitCommonCheck = git rev-parse --git-common-dir 2>$null
    if ($LASTEXITCODE -eq 0 -and $gitCommonCheck) {
        $rawGitCheck = $gitCommonCheck.Trim()
        $candGitCheck = if ([System.IO.Path]::IsPathRooted($rawGitCheck)) { $rawGitCheck } else { Join-Path $ScriptRepoRoot $rawGitCheck }
        $resolvedCommonCheck = Resolve-Path $candGitCheck -ErrorAction SilentlyContinue
        if ($resolvedCommonCheck) {
            $commonParent = Split-Path -Parent $resolvedCommonCheck.Path
            if ($commonParent -and ($commonParent -ne $ScriptRepoRoot)) {
                $RepoRoot = $commonParent
            }
        }
    }
} catch {}

# 2. Forward to Pipeline Finish if --finish specified
if ($Finish) {
    if (-not $TaskId) {
        Write-Host "❌ Error: --finish requires -TaskId <TASK_ID>" -ForegroundColor Red
        exit 1
    }
    $pipelineScript = Join-Path $RepoRoot "scripts\harness_pipeline.ps1"
    $pipeArgs = @("-TaskId", $TaskId)
    if ($IssueId) { $pipeArgs += @("-IssueId", $IssueId) }
    if ($InPlace) { $pipeArgs += "-InPlace" }
    if ($AutoStash) { $pipeArgs += "-AutoStash" }
    & $pipelineScript @pipeArgs
    exit $LASTEXITCODE
}

# 3. Clean Main & Auto-Pull Preflight Hygiene Gate
function Assert-GitWorkingTreeCleanAndSynced {
    param(
        [string]$RepoDirectory,
        [switch]$AutoStash = $false
    )

    Write-Host "`n[Git Hygiene] Verifying Clean Main Invariant & remote synchronization..." -ForegroundColor Cyan
    
    $statusOutput = (git -C $RepoDirectory status --porcelain 2>$null)
    $trackedChanges = @()
    $untrackedSpecs = @()
    if ($statusOutput) {
        foreach ($line in ($statusOutput -split "`r?`n")) {
            if ($line) {
                if ($line.Trim().StartsWith("??")) {
                    $uFile = $line.Trim().Substring(2).Trim()
                    if ($uFile -match '(?i)^docs[\\/](?:specs|plans|stories)[\\/]') {
                        $untrackedSpecs += $uFile
                    }
                } else {
                    $trackedChanges += $line.Trim()
                }
            }
        }
    }

    if ($untrackedSpecs.Count -gt 0) {
        Write-Host "[Git Hygiene] Detected $($untrackedSpecs.Count) untracked specification draft(s) in docs/ — will auto-synchronize to worktree." -ForegroundColor Cyan
    }

    if ($trackedChanges.Count -gt 0) {
        if ($AutoStash) {
            $stashName = "auto-stash-harness-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
            Write-Host "[Git Hygiene] Stashing uncommitted local tracked changes ($stashName)..." -ForegroundColor Yellow
            git -C $RepoDirectory stash push -m "$stashName" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Write-Host "[Git Hygiene] Failed to auto-stash changes." -ForegroundColor Red
                exit 1
            }
        } else {
            Write-Host "[GIT_HYGIENE_DIRTY_MAIN] Working tree at $RepoDirectory has uncommitted tracked changes:" -ForegroundColor Red
            $trackedChanges | ForEach-Object { Write-Host "   $_" -ForegroundColor Yellow }
            Write-Host "[Git Hygiene] To maintain the Clean Main Invariant, please commit, stash, or pass -AutoStash." -ForegroundColor Yellow
            exit 1
        }
    }

    $hasRemote = ((git -C $RepoDirectory remote 2>$null) -contains "origin")
    if ($hasRemote) {
        Write-Host "[Git Hygiene] Fetching origin main..." -ForegroundColor Gray
        git -C $RepoDirectory fetch origin main 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $localHead = (git -C $RepoDirectory rev-parse HEAD 2>$null).Trim()
            $remoteHead = (git -C $RepoDirectory rev-parse origin/main 2>$null).Trim()
            
            if ($localHead -and $remoteHead -and ($localHead -ne $remoteHead)) {
                $behindCount = (git -C $RepoDirectory rev-list --count HEAD..origin/main 2>$null).Trim()
                if ([int]::TryParse($behindCount, [ref]$null) -and [int]$behindCount -gt 0) {
                    Write-Host "[Git Hygiene] Root main is behind origin/main by $behindCount commit(s). Running 'git pull --rebase origin main'..." -ForegroundColor Cyan
                    $pullOut = git -C $RepoDirectory pull --rebase origin main 2>&1
                    if ($LASTEXITCODE -ne 0) {
                        Write-Host "[GIT_PULL_REBASE_FAILED] Rebase on origin/main failed:`n$pullOut" -ForegroundColor Red
                        exit 1
                    }
                    Write-Host "[Git Hygiene] Successfully synchronized root main with origin/main." -ForegroundColor Green
                }
            } else {
                Write-Host "[Git Hygiene] Root main is fully synchronized with origin/main." -ForegroundColor Green
            }
        } else {
            Write-Host "[Git Hygiene] Warning: Could not fetch from origin main. Proceeding with local HEAD." -ForegroundColor Yellow
        }
    } else {
        Write-Host "[Git Hygiene] No remote 'origin' detected. Proceeding with local HEAD." -ForegroundColor Gray
    }
}

Assert-GitWorkingTreeCleanAndSynced -RepoDirectory $RepoRoot -AutoStash:$AutoStash

# 4. Normalize inputs
$cleanIssueId = if ($IssueId) { ($IssueId -replace '^(?i)(?:issue[-_]?|#)+', '') } else { "ad-hoc" }

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  Nautilus Harness OS: Unified Git & Lifecycle Flow      " -ForegroundColor Cyan
Write-Host "  Issue: #$cleanIssueId | Title: $Title" -ForegroundColor Cyan
Write-Host "  Risk Lane: $RiskLane" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 5. Handle Tier 1 (Fast-Track Main)
if ($RiskLane -eq "tiny") {
    Write-Host @"

[TIER 1: FAST-TRACK (MAIN)]
• Scope       : Documentation, comments, typos, minor non-code adjustments.
• Allowed     : docs/**, *.md, reports/**
• Worktree    : None required (edits directly on main).

Next Steps:
  1. Make edits directly in repository root: $RepoRoot
  2. Verify git status: git diff --stat
  3. Commit: git commit -m `"docs(#$cleanIssueId): $Title`"
  4. Push:   git push origin main
  5. Close:  gh issue close $cleanIssueId
"@ -ForegroundColor Yellow
    exit 0
}

# 6. Tier 3: Isolated Worktree Setup
# Resolve Active Runtime Binary
$LocalRegistry = Join-Path $RepoRoot "harness\config\runtime_registry.yaml"
$ActiveRuntime = $null
if (Test-Path $LocalRegistry) {
    $regText = Get-Content $LocalRegistry -Raw
    if ($regText -match '(?m)^\s*active_runtime\s*:\s*([^\r\n#]+)') {
        $ActiveRuntime = $matches[1].Trim().Trim('"').Trim("'")
    }
}
$CliPath = Join-Path $RepoRoot "scripts\bin\nautilus-harness-runtime.exe"
if (-not (Test-Path $CliPath)) {
    $CliPath = Join-Path $RepoRoot "scripts\bin\harness-cli.exe"
}
if ($ActiveRuntime) {
    $candRelExe = Join-Path $RepoRoot "bin\releases\$ActiveRuntime\nautilus-harness-runtime.exe"
    if (Test-Path $candRelExe) {
        $CliPath = $candRelExe
    }
}

Write-Host "`n[Flow Step 1/4] Registering story in Harness OS..." -ForegroundColor Cyan
$startArgs = @("start", "--issue", $cleanIssueId, "--title", $Title, "--risk-lane", $RiskLane)
if ($Objective) { $startArgs += @("--objective", $Objective) }
$startOut = & $CliPath @startArgs 2>&1
$startExit = $LASTEXITCODE
if ($startExit -ne 0) {
    Write-Host "❌ Failed to start story:`n$startOut" -ForegroundColor Red
    exit $startExit
}
Write-Host ($startOut | Out-String).Trim() -ForegroundColor Gray

# Extract TaskId
$resolvedTaskId = $null
foreach ($line in ($startOut -split "`r?`n")) {
    if ($line -match '(?i)task(?:_id)?\s*[:=]\s*([a-zA-Z0-9_\-]+)') {
        $resolvedTaskId = $matches[1].Trim()
        break
    }
    if ($line -match '(story-auto-[a-zA-Z0-9_\-]+)') {
        $resolvedTaskId = $matches[1].Trim()
        break
    }
}
if (-not $resolvedTaskId -and (Test-Path (Join-Path $RepoRoot "phase_packages"))) {
    $latestPackage = Get-ChildItem -Path (Join-Path $RepoRoot "phase_packages") -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($latestPackage) {
        $resolvedTaskId = $latestPackage.Name
    }
}
if (-not $resolvedTaskId) {
    $resolvedTaskId = "story-auto-$(Get-Date -Format 'yyyyMMdd')-issue-$cleanIssueId-task"
}
Write-Host "✓ Active Task ID: $resolvedTaskId" -ForegroundColor Green

Write-Host "`n[Flow Step 2/4] Analyzing and specifying story contract..." -ForegroundColor Cyan
$analyzeOut = & $CliPath analyze --issue $cleanIssueId 2>&1
Write-Host ($analyzeOut | Out-String).Trim() -ForegroundColor Gray

$specifyOut = & $CliPath specify --issue $cleanIssueId 2>&1
Write-Host ($specifyOut | Out-String).Trim() -ForegroundColor Gray

Write-Host "`n[Flow Step 3/4] Provisioning Canonical Task Worktree with 4-Tier Slicing..." -ForegroundColor Cyan
$WorktreeParent = Join-Path $RepoRoot ".worktrees"
if (-not (Test-Path $WorktreeParent)) {
    New-Item -ItemType Directory -Path $WorktreeParent -Force | Out-Null
}
$WorktreeDir = Join-Path $WorktreeParent "task-$resolvedTaskId"
$BranchName = "harness/$resolvedTaskId"

if (-not (Test-Path $WorktreeDir)) {
    $existingBranch = git branch --list $BranchName
    if ($existingBranch) {
        git worktree add "$WorktreeDir" $BranchName 2>&1 | Out-Null
    } else {
        git worktree add -b $BranchName "$WorktreeDir" HEAD 2>&1 | Out-Null
    }
}

# Slicing Tier 2: Junctions
foreach ($jDir in @(".venv", "graphify-out", ".codegraph")) {
    $jSrc = Join-Path $RepoRoot $jDir
    $jDst = Join-Path $WorktreeDir $jDir
    if ((Test-Path $jSrc) -and -not (Test-Path $jDst)) {
        cmd /c mklink /J "$jDst" "$jSrc" 2>$null | Out-Null
    }
}

# Slicing Tier 3: Binary SSOT
if ($ActiveRuntime) {
    $srcActDir = Join-Path $RepoRoot "bin\releases\$ActiveRuntime"
    $dstActDir = Join-Path $WorktreeDir "bin\releases\$ActiveRuntime"
    if (Test-Path $srcActDir) {
        if (-not (Test-Path $dstActDir)) {
            New-Item -ItemType Directory -Path $dstActDir -Force | Out-Null
        }
        Copy-Item "$srcActDir\*" "$dstActDir\" -Force -ErrorAction SilentlyContinue
    }
}

# Copy Environment & Public Wrappers
foreach ($f in @(".env", "harness.cmd", "harness.ps1", "harness.db")) {
    $srcF = Join-Path $RepoRoot $f
    if (Test-Path $srcF) {
        Copy-Item $srcF (Join-Path $WorktreeDir $f) -Force -ErrorAction SilentlyContinue
    }
}
$cliDestDir = Join-Path $WorktreeDir "scripts\bin"
if (-not (Test-Path $cliDestDir)) {
    New-Item -ItemType Directory -Path $cliDestDir -Force | Out-Null
}
foreach ($legacyName in @("harness-cli.exe", "nautilus-harness-runtime.exe")) {
    Copy-Item $CliPath (Join-Path $cliDestDir $legacyName) -Force -ErrorAction SilentlyContinue
}

# Orca IDE Registration
$orcaCmd = Get-Command orca -ErrorAction SilentlyContinue
if ($orcaCmd -and $orcaCmd.Source) {
    try { & $orcaCmd.Source worktree set --worktree "$WorktreeDir" --parent-worktree "$RepoRoot" 2>$null | Out-Null } catch {}
}

# Synchronize Specs & Plans into Worktree (ISSUE #170 / SPEC_08)
$syncSpecScript = Join-Path $RepoRoot "scripts\sync_spec_worktree.py"
if (Test-Path $syncSpecScript) {
    Write-Host "[Flow Step 3.5] Inheriting & Synchronizing Specs into Worktree..." -ForegroundColor Cyan
    try {
        & python $syncSpecScript --worktree $WorktreeDir --direction to-worktree 2>$null | Out-Null
    } catch {}
}

# Seal Context Manifest inside Worktree
Push-Location $WorktreeDir
try {
    & (Join-Path $WorktreeDir "harness.cmd") prepare --task $resolvedTaskId 2>&1 | Out-Null
} finally {
    Pop-Location
}

# Step 4: Emit Task State Card
Write-Host "`n[Flow Step 4/4] Emitting Task State Card..." -ForegroundColor Cyan
$contractPath = Join-Path $WorktreeDir "task_contract.json"
if (-not (Test-Path $contractPath)) {
    $candPaths = @(
        (Join-Path $RepoRoot "phase_packages\$resolvedTaskId\task_contract.json"),
        (Join-Path $RepoRoot "phase_packages\$resolvedTaskId\v1.0.0\task_contract.json"),
        (Join-Path $RepoRoot "docs\governance\task_contracts\${resolvedTaskId}_TASK_CONTRACT.json")
    )
    foreach ($cp in $candPaths) {
        if (Test-Path $cp) {
            Copy-Item $cp $contractPath -Force
            break
        }
    }
}

$allowedPathsText = "See task_contract.json"
$verifCmdsText = "See command_manifest.yaml"
if (Test-Path $contractPath) {
    try {
        $tcObj = Get-Content $contractPath -Raw | ConvertFrom-Json
        if ($tcObj.allowed_paths) {
            $allowedPathsText = ($tcObj.allowed_paths -join ", ")
        }
        if ($tcObj.verification_command_ids) {
            $verifCmdsText = ($tcObj.verification_command_ids -join ", ")
        }
    } catch {}
}

$cardContent = @"
================================================================================
                      NAUTILUS HARNESS OS — TASK STATE CARD
================================================================================
TASK_ID:               $resolvedTaskId
ISSUE_ID:              #$cleanIssueId
TITLE:                 $Title
RISK_LANE:             $RiskLane
BRANCH:                $BranchName
WORKTREE:              $WorktreeDir
ACTIVE_RUNTIME:        $ActiveRuntime
ALLOWED_PATHS:         $allowedPathsText
VERIFICATION_CMDS:     $verifCmdsText
SEALED_AT:             $((Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
================================================================================
"@
Set-Content -Path (Join-Path $WorktreeDir "TASK_STATE_CARD.txt") -Value $cardContent -Encoding UTF8
Write-Host $cardContent -ForegroundColor Yellow

if ($Pipeline) {
    Write-Host "`n[Flow] Executing pipeline immediately (-Pipeline requested)..." -ForegroundColor Cyan
    & (Join-Path $RepoRoot "scripts\harness_pipeline.ps1") -TaskId $resolvedTaskId -IssueId $cleanIssueId
    exit $LASTEXITCODE
}

Write-Host @"
================================================================================
🚀 WORKTREE IS READY FOR AGENT IMPLEMENTATION!
================================================================================
Directions for Agent / Developer:
  1. Switch to worktree:
     cd $WorktreeDir

  2. Implement code strictly within:
     $allowedPathsText

  3. Verify code changes:
     $verifCmdsText

  4. When ready to verify, seal with 2PC Owner approval, and close:
     .\harness.cmd pipeline -TaskId $resolvedTaskId -IssueId $cleanIssueId
     (This automatically verifies, awaits Owner approval, merges to main,
      pushes to origin/main, closes GitHub Issue #$cleanIssueId, and removes worktree!)
================================================================================
"@ -ForegroundColor Green
