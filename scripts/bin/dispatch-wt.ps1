<#
.SYNOPSIS
    Automated Worktree Dispatcher for Accelerated Harness Flow & Orca.
.DESCRIPTION
    Enforces the Mandatory Interactive Risk Lane Gate (SPEC_02 Section 2.1),
    switches to a persistent worktree (or in-place root branch for 'tiny' lane),
    resets branch to base, injects UTF-8 (no-BOM) task_contract.json,
    configures shared CARGO_TARGET_DIR build cache, and runs preflight verification.
.EXAMPLE
    .\dispatch-wt.ps1 -Worktree wt2 -Task task-story-123
    .\dispatch-wt.ps1 -Worktree wt2 -Task task-story-123 -RiskLane normal
    .\dispatch-wt.ps1 -Task doc-fix-typo -RiskLane tiny
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet(
        "wt1", "wt2", "wt3", "wt4", "wt5", "wt6", "wt7",
        "wt1-common-icd", "wt2-module-a-data", "wt3-module-b-strategy",
        "wt4-module-c-learning", "wt5-module-d-telemetry", "wt6-module-e-and-node",
        "wt7-post-release-and-db-v40-sync",
        "wt-interactive-gate"
    )]
    [string]$Worktree,

    [Parameter(Mandatory = $true)]
    [string]$Task,

    [Parameter(Mandatory = $false)]
    [ValidateSet("tiny", "normal", "high_risk")]
    [string]$RiskLane,

    [Parameter(Mandatory = $false)]
    [string]$BaseBranch = "origin/main",

    [Parameter(Mandatory = $false)]
    [switch]$Force,

    [Parameter(Mandatory = $false)]
    [switch]$SkipPreflight
)

$ErrorActionPreference = "Stop"

$RootRepo = "D:\nautilus-rust-v2"
$HarnessRoot = "D:\harness-flow"

# 1. Normalize Worktree Mapping (PLAN_03 Task 2.2)
$WtShortMap = @{
    "wt1" = "wt1-common-icd"
    "wt2" = "wt2-module-a-data"
    "wt3" = "wt3-module-b-strategy"
    "wt4" = "wt4-module-c-learning"
    "wt5" = "wt5-module-d-telemetry"
    "wt6" = "wt6-module-e-and-node"
    "wt7" = "wt7-post-release-and-db-v40-sync"
}

$AllowedPathsMap = @{
    "wt1-common-icd"                   = @("crates/common-icd/**")
    "wt2-module-a-data"                = @("crates/module-a-data-plane/**")
    "wt3-module-b-strategy"            = @("crates/module-b-strategy-core/**")
    "wt4-module-c-learning"            = @("crates/module-c-learning-loop/**")
    "wt5-module-d-telemetry"           = @("crates/module-d-telemetry/**")
    "wt6-module-e-and-node"            = @("crates/module-e-risk-recon/**", "crates/nautilus-rust-node/**")
    "wt7-post-release-and-db-v40-sync" = @("crates/**", "docs/**", "sql/**", "configs/**")
    "wt-interactive-gate"              = @(
        "D:/harness-flow/scripts/bin/dispatch-wt.ps1",
        "docs/specs/SPEC_02_HARNESS_FLOW_ACCELERATION_AND_ORCA_PARALLEL_EXECUTION.md",
        "docs/plans/PLAN_03_HARNESS_FLOW_ACCELERATION_AND_ORCA_DISPATCH.md"
    )
}

$WtName = if ($Worktree -and $WtShortMap.ContainsKey($Worktree)) {
    $WtShortMap[$Worktree]
} elseif ($Worktree) {
    $Worktree
} else {
    "root-fast-path"
}

# 1.5. Mandatory Interactive Risk Lane Gate (SPEC_02 Section 2.1 & PLAN_03 Task 2.0)
if (-not $PSBoundParameters.ContainsKey('RiskLane') -or -not $RiskLane) {
    $blastPreview = if ($AllowedPathsMap.ContainsKey($WtName)) {
        ($AllowedPathsMap[$WtName] -join ", ")
    } else {
        "docs/**, configs/** (In-Place Root Fast-Path)"
    }
    Write-Host "`n========================================================================" -ForegroundColor Magenta
    Write-Host " [MANDATORY INTERACTIVE GATE] Vui long phe duyet Luong Rui Ro (SPEC_02 Muc 2.1)" -ForegroundColor Magenta
    Write-Host " Task: $Task | Target Worktree: $WtName" -ForegroundColor Yellow
    Write-Host " Blast Radius (allowed_paths): $blastPreview" -ForegroundColor Cyan
    Write-Host "------------------------------------------------------------------------" -ForegroundColor Gray
    Write-Host " [1] (Recommended) normal : Tai su dung Worktree co dinh, cach ly nhanh, chay chu trinh Harness Flow chuan." -ForegroundColor White
    Write-Host " [2] tiny                : Fast-Path tren root branch (docs, config, 1 test don le < 2 phut)." -ForegroundColor White
    Write-Host " [3] high_risk           : Aerospace Strict, bat buoc kiem thu Golden Vector vi sai." -ForegroundColor White
    Write-Host "------------------------------------------------------------------------" -ForegroundColor Gray

    $choice = Read-Host "Nhap lua chon cua ban [1, 2, 3] (Nhan Enter de chon 1 - normal)"
    switch ($choice.Trim()) {
        "2" { $RiskLane = "tiny" }
        "3" { $RiskLane = "high_risk" }
        default { $RiskLane = "normal" }
    }
    Write-Host "[APPROVED] Owner da chon Luong Rui Ro: $RiskLane" -ForegroundColor Green
    Write-Host "========================================================================`n" -ForegroundColor Magenta
}

if ($RiskLane -ne "tiny" -and -not $Worktree) {
    Write-Error "[DISPATCH_ERROR] Parameter -Worktree (wt1..wt6) is mandatory when RiskLane is '$RiskLane'."
    exit 1
}

$TargetDir = if ($RiskLane -eq "tiny") { $RootRepo } else { Join-Path "$RootRepo\.worktrees" $WtName }

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host " [Harness Flow Dispatcher] Accelerating Worktree: $WtName" -ForegroundColor Cyan
Write-Host " Task ID   : $Task" -ForegroundColor Yellow
Write-Host " Risk Lane : $RiskLane" -ForegroundColor Yellow
Write-Host " Target Dir: $TargetDir" -ForegroundColor Yellow
Write-Host "========================================================================" -ForegroundColor Cyan

# Helper: Resolve base git ref with graceful offline fallback
function Resolve-BaseGitRef {
    param([string]$RepoPath, [string]$PreferredRef)
    git -C $RepoPath fetch origin --quiet 2>$null
    $null = git -C $RepoPath rev-parse --verify $PreferredRef 2>$null
    if ($LASTEXITCODE -eq 0) {
        return $PreferredRef
    }
    $null = git -C $RepoPath rev-parse --verify "main" 2>$null
    if ($LASTEXITCODE -eq 0) {
        return "main"
    }
    return "HEAD"
}

# Helper: Write JSON UTF-8 without BOM (compatible with Rust serde_json)
function Write-Utf8NoBomJson {
    param([string]$FilePath, [object]$DataObject)
    $jsonText = $DataObject | ConvertTo-Json -Depth 6
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($FilePath, $jsonText, $utf8NoBom)
}

# 2. Configure Shared Cargo Target Environment (SPEC_02 Section 1 & PLAN_03 Task 1.2)
$env:CARGO_TARGET_DIR = "D:/nautilus-rust-v2/target"
Write-Host "[CACHE] CARGO_TARGET_DIR set to: $env:CARGO_TARGET_DIR" -ForegroundColor Green

$nowIso = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

# 3. Fast-Path Handling for "tiny" Risk Lane (In-Place Branch at Root - PLAN_03 Task 2.3)
if ($RiskLane -eq "tiny") {
    Write-Host "[FAST-PATH] Detected 'tiny' risk lane. Bypassing full worktree ceremony." -ForegroundColor Green
    Set-Location $RootRepo
    $resolvedBase = Resolve-BaseGitRef -RepoPath $RootRepo -PreferredRef $BaseBranch
    git checkout -B "fix/$Task" $resolvedBase

    $tinyContractFile = Join-Path $RootRepo "task_contract.json"
    $tinyContractObj = [ordered]@{
        schema_version     = "1.0.0"
        task_id            = $Task
        risk_lane          = "tiny"
        worktree           = "root-fast-path"
        allowed_paths      = @("docs/**", "configs/**", ".agents/**")
        forbidden_paths    = @("crates/nautilus-rust-node/src/bin/arch_doc_sync.rs", "docs/architecture/migration_ssot_registry.json")
        risk_lane_approval = [ordered]@{
            selected_lane = "tiny"
            approved_by   = "owner"
            timestamp     = $nowIso
        }
        created_at         = $nowIso
    }
    Write-Utf8NoBomJson -FilePath $tinyContractFile -DataObject $tinyContractObj
    Write-Host "[CONTRACT] Generated $tinyContractFile (UTF-8 no-BOM) for tiny fast-path." -ForegroundColor Green
    Write-Host "[READY] In-place branch created at $RootRepo [fix/$Task]." -ForegroundColor Green
    Write-Host "Next step: Implement change, run 'cargo run --bin arch_doc_sync -- --sync --verify', then merge." -ForegroundColor Green
    exit 0
}

# 4. Persistent Worktree Validation (SPEC_02 Section 3.2.1)
if (-not (Test-Path $TargetDir)) {
    Write-Error "[DISPATCH_ERROR] Worktree directory does not exist: $TargetDir"
    exit 1
}

Set-Location $TargetDir

# Check clean status (ignore untracked task_contract.json from prior dispatch)
$rawStatus = git status --porcelain
$dirtyLines = @()
if ($rawStatus) {
    foreach ($line in ($rawStatus -split "`r?`n")) {
        $trimmed = $line.Trim()
        if ($trimmed -and $trimmed -ne "?? task_contract.json") {
            $dirtyLines += $line
        }
    }
}

if ($dirtyLines.Count -gt 0) {
    $statusText = $dirtyLines -join "`n"
    Write-Warning "[WORKTREE_DIRTY] Worktree $WtName contains uncommitted changes:`n$statusText"
    $doReset = $Force.IsPresent
    if (-not $doReset) {
        $confirm = Read-Host "Do you want to force reset worktree to $BaseBranch? (y/N)"
        $doReset = ($confirm -eq "y" -or $confirm -eq "Y")
    }
    if ($doReset) {
        git reset --hard HEAD
        git clean -fd
    } else {
        Write-Error "[ABORT] Dispatch halted to protect uncommitted changes."
        exit 1
    }
}

# 5. Fetch & Checkout Task Branch (SPEC_02 Section 3.2.2)
$resolvedBase = Resolve-BaseGitRef -RepoPath $TargetDir -PreferredRef $BaseBranch
Write-Host "[GIT] Checking out branch 'task/$Task' from $resolvedBase..." -ForegroundColor Blue
git checkout -B "task/$Task" $resolvedBase

# 6. Injected Task Contract Generation (SPEC_02 Section 3.2.3 & PLAN_03 Task 2.4)
$contractFile = Join-Path $TargetDir "task_contract.json"
$allowedPaths = if ($AllowedPathsMap.ContainsKey($WtName)) { $AllowedPathsMap[$WtName] } else { @("crates/**") }
$contractObj = [ordered]@{
    schema_version     = "1.0.0"
    task_id            = $Task
    risk_lane          = $RiskLane
    worktree           = $WtName
    allowed_paths      = $allowedPaths
    forbidden_paths    = @("crates/nautilus-rust-node/src/bin/arch_doc_sync.rs", "docs/architecture/migration_ssot_registry.json")
    risk_lane_approval = [ordered]@{
        selected_lane = $RiskLane
        approved_by   = "owner"
        timestamp     = $nowIso
    }
    created_at         = $nowIso
}
Write-Utf8NoBomJson -FilePath $contractFile -DataObject $contractObj
Write-Host "[CONTRACT] Generated $contractFile with allowed_paths: $($allowedPaths -join ', ')" -ForegroundColor Green

# 7. Preflight Verification (SPEC_02 Section 3.2.4)
if (-not $SkipPreflight) {
    $routerCmd = Join-Path $HarnessRoot "harness-rust.cmd"
    if (Test-Path $routerCmd) {
        Write-Host "[PREFLIGHT] Running Harness Rust Doct & Boundary Verification on $TargetDir..." -ForegroundColor Cyan
        & cmd /c "`"$routerCmd`" --repo-root `"$TargetDir`" --verify"
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "[PREFLIGHT_WARN] arch_doc_sync verification returned non-zero ($LASTEXITCODE). Review directives above."
        } else {
            Write-Host "[PREFLIGHT] Worktree verified PASS." -ForegroundColor Green
        }
    }
}

Write-Host "`n========================================================================" -ForegroundColor Cyan
Write-Host " [DISPATCH SUCCESS] Worker session is ready in: $TargetDir" -ForegroundColor Green
Write-Host " In Orca Worker Pane, execute:" -ForegroundColor Yellow
Write-Host "   cd $TargetDir" -ForegroundColor White
Write-Host "   D:\harness-flow\harness.ps1 cycle --task $Task --until READY_FOR_OWNER_REVIEW" -ForegroundColor White
Write-Host "========================================================================" -ForegroundColor Cyan
