<#
.SYNOPSIS
    Deterministic Post-Tool Lint and DO-178C Anti-Stub / @doct Guard
.DESCRIPTION
    Supports both direct CLI invocation (-FilePath) and Antigravity / Cloud-Harness
    post_tool stdin JSON (-AntigravityJson). Performs fast (<150ms) Rust DO-178C
    anti-stub & 8-tag @doct header validation and Python syntax validation.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$FilePath = "",

    [Parameter(Mandatory = $false)]
    [switch]$AntigravityJson
)

$ErrorActionPreference = "Stop"

$jsonMode = [bool]$AntigravityJson
if ([string]::IsNullOrWhiteSpace($FilePath) -and [Console]::IsInputRedirected) {
    $stdinRaw = [Console]::In.ReadToEnd()
    if (-not [string]::IsNullOrWhiteSpace($stdinRaw)) {
        $jsonMode = $true
        try {
            $payload = $stdinRaw | ConvertFrom-Json
            $toolName = ""
            if ($payload.toolCall -and $payload.toolCall.name) {
                $toolName = [string]$payload.toolCall.name
            } elseif ($payload.tool_name) {
                $toolName = [string]$payload.tool_name
            }
            $mutationTools = @("write_file", "write_to_file", "edit_file", "replace_file_content", "multi_replace_file_content")
            if ([string]::IsNullOrWhiteSpace($toolName) -or ($mutationTools -notcontains $toolName.ToLowerInvariant())) {
                exit 0
            }
            $toolArgs = if ($payload.toolCall -and $payload.toolCall.args) { $payload.toolCall.args } else { $payload.tool_input }
            if ($toolArgs) {
                foreach ($propName in @("Path", "TargetFile", "FilePath", "file_path", "path")) {
                    if ($toolArgs.PSObject.Properties.Match($propName).Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$toolArgs.$propName)) {
                        $FilePath = [string]$toolArgs.$propName
                        break
                    }
                }
            }
        } catch {
            # Non-blocking post-tool lint on malformed payload
            exit 0
        }
    }
}

if ([string]::IsNullOrWhiteSpace($FilePath) -or -not (Test-Path -LiteralPath $FilePath)) {
    if (-not $jsonMode) {
        Write-Host "[POST_LINT_SKIP] Target '$FilePath' does not exist or was not a file mutation."
    }
    exit 0
}

# 1. Rust Source Anti-Stub & 8-Tag @doct Header Check (.rs)
if ($FilePath.EndsWith(".rs", [System.StringComparison]::OrdinalIgnoreCase)) {
    $normRs = $FilePath.Replace("\", "/")
    $isSelfHarnessScanner = (
        $normRs.EndsWith("/crates/nautilus-rust-harness/src/main.rs", [System.StringComparison]::OrdinalIgnoreCase) -or
        $normRs.EndsWith("/crates/nautilus-rust-harness/src/doct_scanner.rs", [System.StringComparison]::OrdinalIgnoreCase) -or
        $normRs.EndsWith("/crates/nautilus-rust-harness/src/quality_audit.rs", [System.StringComparison]::OrdinalIgnoreCase) -or
        $normRs.EndsWith("/crates/nautilus-rust-harness/src/semantic_gates.rs", [System.StringComparison]::OrdinalIgnoreCase) -or
        $normRs.EndsWith("/crates/nautilus-rust-harness/src/universal_gates.rs", [System.StringComparison]::OrdinalIgnoreCase)
    )
    $isArchSyncBin = $normRs.EndsWith("arch_doc_sync.rs", [System.StringComparison]::OrdinalIgnoreCase)
    if ($normRs -match "/crates/[^/]+/src/" -and -not $isArchSyncBin -and -not $isSelfHarnessScanner) {
        $rsContent = Get-Content -LiteralPath $FilePath -Raw -ErrorAction SilentlyContinue
        if ($rsContent) {
            if ($rsContent -match "todo!\(\)|unimplemented!\(\)|//\s*(TODO|FIXME|STUB|PLACEHOLDER)") {
                Write-Warning "[POST_LINT_WARNING: RUST_STUB_SLOP] Forbidden stub/todo marker detected in '$FilePath' (DO-178C DAL-A)."
                if (-not $jsonMode) { exit 2 }
            }
            foreach ($reqTag in @("@module:", "@pillar:", "@icd_layers:", "@python_origin:", "@q1_owner:", "@q2_coupling:", "@q3_bounds:", "@q4_test:")) {
                if ($rsContent -notmatch [regex]::Escape($reqTag)) {
                    Write-Warning "[POST_LINT_WARNING: MISSING_DOCT_TAG] Required header tag '$reqTag' missing in '$FilePath'."
                    if (-not $jsonMode) { exit 3 }
                }
            }
            # Fast (<150ms) fail-open unwrap / unwrap_or check on production lines before #[cfg(test)] (`R8.2`)
            $prodChunk = ($rsContent -split '(?m)^\s*#\[cfg\(test\)\]\s*(\r?\n\s*#\[[^\]]+\])*\s*\r?\n\s*(pub\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*')[0]
            if ($prodChunk -match '(?m)^[^/\r\n]*\.(unwrap\(\)|expect\()') {
                Write-Warning "[POST_LINT_WARNING: NAKED_UNWRAP_OR_EXPECT] Production code in '$FilePath' appears to call .unwrap()/.expect(). Propagate Result with `?` or ok_or_else()."
            }
            if ($prodChunk -match '(?i)(kill_switch|validate_operator_unlock_token|reconcil|live_stage|emergency_halt)[^\r\n]*\.unwrap_or(_default)?\s*\(\s*(false|true)?\s*\)' -or
                $prodChunk -match '(?i)(try_get|row\.get|\.parse::<f64>\(\))[^\r\n]*\.unwrap_or\s*\(\s*0\.0\s*\)') {
                Write-Warning "[POST_LINT_WARNING: FAIL_OPEN_UNWRAP_OR] Safety/SQL path in '$FilePath' uses fail-open .unwrap_or(...). Return Result::Err explicitly (L5_FAIL_CLOSED)."
            }
            if (-not $jsonMode) {
                Write-Host "[POST_LINT_PASS] Rust DO-178C anti-stub & 8 @doct header check passed for '$FilePath'."
            }
        }
    }
}

# 2. PowerShell Syntax Parse Check (.ps1)
if ($FilePath.EndsWith(".ps1", [System.StringComparison]::OrdinalIgnoreCase)) {
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($FilePath, [ref]$null, [ref]$parseErrors)
    if ($parseErrors -and $parseErrors.Count -gt 0) {
        $errMsg = ($parseErrors | ForEach-Object { "Line $($_.Extent.StartLineNumber): $($_.Message)" }) -join "; "
        Write-Warning "[POST_LINT_WARNING: PS1_SYNTAX_ERROR] PowerShell syntax error in '$FilePath': $errMsg"
        if (-not $jsonMode) { exit 1 }
    } elseif (-not $jsonMode) {
        Write-Host "[POST_LINT_PASS] PowerShell AST parse succeeded for '$FilePath'."
    }
}

# 3. JSON Syntax Check (.json)
if ($FilePath.EndsWith(".json", [System.StringComparison]::OrdinalIgnoreCase)) {
    try {
        $null = Get-Content -LiteralPath $FilePath -Raw | ConvertFrom-Json
        if (-not $jsonMode) {
            Write-Host "[POST_LINT_PASS] JSON syntax verification succeeded for '$FilePath'."
        }
    } catch {
        Write-Warning "[POST_LINT_WARNING: JSON_SYNTAX_ERROR] Invalid JSON in '$FilePath': $($_.Exception.Message)"
        if (-not $jsonMode) { exit 1 }
    }
}

exit 0
