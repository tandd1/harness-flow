<#
.SYNOPSIS
    Deterministic Post-Tool Lint and Freshness Hook
.DESCRIPTION
    Runs syntax compilation validation on mutated code, and triggers
    AST knowledge graph updates (Graphify/CodeGraph) to maintain environment freshness.
.PARAMETER FilePath
    Absolute or relative path to the file that was modified.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$FilePath
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $FilePath)) {
    Write-Host "[POST_LINT_SKIP] Target '$FilePath' does not exist (may have been deleted)."
    exit 0
}

# 1. Python Syntax Compile Check
if ($FilePath.EndsWith(".py")) {
    try {
        $compileOutput = & python -m py_compile "$FilePath" 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Error "[VIOLATION: SYNTAX_ERROR] Python syntax compilation failed for '$FilePath':`n$compileOutput"
            exit 1
        }
        Write-Host "[POST_LINT_PASS] Python syntax verification succeeded for '$FilePath'."

        # 1.5 Shift-Left Unslop & Quality Guard
        $unslopScript = Join-Path (Get-Item $PSScriptRoot).Parent.Parent.FullName "tools\harness\unslop_guard.py"
        if (Test-Path $unslopScript) {
            $unslopOutput = & python "$unslopScript" "$FilePath" 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "[POST_LINT_WARNING] Shift-left slop detected in '$FilePath':`n$unslopOutput"
            } else {
                Write-Host "[POST_LINT_PASS] Unslop check passed for '$FilePath'."
            }
        }

        # 1.6 Aerospace Coupling & Silent Fallback Guard
        $aeroGuard = Join-Path (Get-Item $PSScriptRoot).Parent.Parent.FullName "scripts\guards\aerospace_icd_guard.py"
        if (Test-Path $aeroGuard) {
            $aeroOutput = & python "$aeroGuard" --files "$FilePath" 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "[POST_LINT_WARNING] Aerospace coupling violation in '$FilePath':`n$aeroOutput"
            } else {
                Write-Host "[POST_LINT_PASS] Aerospace coupling check passed for '$FilePath'."
            }
        }
    } catch {
        Write-Error "[VIOLATION: SYNTAX_CHECK_FAILED] Error executing py_compile: $_"
        exit 1
    }
}

# 1.7 Rust Source Anti-Stub & @doct Header Check (.rs)
if ($FilePath.EndsWith(".rs")) {
    $normRs = $FilePath.Replace("\", "/")
    if ($normRs -match "/crates/[^/]+/src/" -and -not $normRs.EndsWith("arch_doc_sync.rs")) {
        $rsContent = Get-Content -Path $FilePath -Raw -ErrorAction SilentlyContinue
        if ($rsContent) {
            if ($rsContent -match "todo!\(\)|unimplemented!\(\)|//\s*(TODO|FIXME|STUB|PLACEHOLDER)") {
                Write-Error "[VIOLATION: RUST_STUB_SLOP] Forbidden stub/todo marker detected in '$FilePath' (DO-178C DAL-A)."
                exit 2
            }
            foreach ($reqTag in @("@module:", "@pillar:", "@icd_layers:", "@python_origin:", "@q1_owner:", "@q2_coupling:", "@q3_bounds:", "@q4_test:")) {
                if ($rsContent -notmatch [regex]::Escape($reqTag)) {
                    Write-Error "[VIOLATION: MISSING_DOCT_TAG] Required header tag '$reqTag' missing in '$FilePath'."
                    exit 3
                }
            }
            Write-Host "[POST_LINT_PASS] Rust DO-178C anti-stub & 8 @doct header check passed for '$FilePath'."
        }
    }
}

# 2. Graphify Knowledge Graph Freshness Check
$repoRoot = (Get-Item $PSScriptRoot).Parent.Parent.FullName
$graphifyOut = Join-Path $repoRoot "graphify-out"
if (Test-Path (Join-Path $graphifyOut "graph.json")) {
    $graphifyBin = Get-Command graphify -ErrorAction SilentlyContinue
    if ($graphifyBin) {
        try {
            Write-Host "[GRAPHIFY_UPDATE] Triggering AST-only incremental update for graphify..."
            & graphify update . 2>&1 | Out-Null
            Write-Host "[GRAPHIFY_UPDATE] Graphify knowledge graph refreshed."
        } catch {
            Write-Warning "Non-fatal: graphify update encounter an issue: $_"
        }
    }
}

Write-Host "[POST_LINT_PASS] Post-tool verification completed for '$FilePath'."
exit 0
