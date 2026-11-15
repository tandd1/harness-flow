<#
.SYNOPSIS
    Deterministic Pre-Tool Guardrail Hook
.DESCRIPTION
    Enforces repository root security invariants, credential safety (Zero Secrets),
    and mutation boundaries before any file modification is committed or applied.
.PARAMETER FilePath
    Absolute or relative path to the file intended for mutation.
.PARAMETER Action
    Mutation action: 'edit', 'create', 'delete'.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$FilePath,

    [Parameter(Mandatory = $false)]
    [ValidateSet("edit", "create", "delete")]
    [string]$Action = "edit",

    [Parameter(Mandatory = $false)]
    [string]$TaskContractPath = ""
)

$ErrorActionPreference = "Stop"

# 1. Normalize Path
$resolvedPath = $FilePath.Replace("\", "/")

# 2. Immutable Root Files (Non-overridable by any task or agent)
$immutablePatterns = @(
    "^AGENTS\.md$",
    "^\.agents/rules/ssot-and-atlas-governance\.md$",
    "^\.agents/rules/credential-safety\.md$",
    "^phase_registry\.md$",
    "(^|/)task_contract\.json$",
    "^docs/architecture/migration_ssot_registry\.json$"
)

foreach ($pattern in $immutablePatterns) {
    if ($resolvedPath -match $pattern) {
        Write-Error "[VIOLATION: IMMUTABLE_ROOT_BOUNDARY] Attempted mutation on protected root governance file: '$FilePath'. Manual owner approval required."
        exit 1
    }
}

# 3. Credential Protection Check (Zero Secrets Invariant)
if ($Action -ne "delete" -and (Test-Path $FilePath)) {
    $rawContent = Get-Content -Path $FilePath -Raw -ErrorAction SilentlyContinue
    if ($rawContent) {
        $secretPatterns = @(
            "(?i)(api[_-]?key|secret_key|private_key|auth_token)\s*[:=]\s*['""][a-zA-Z0-9_\-\.]{20,}['""]",
            "(?i)(postgres|redis|mysql)://(?!\{)[a-zA-Z0-9_\-]+:[^@\{\}]+@[a-zA-Z0-9_\-\.]+",
            "(?i)BEGIN\s+(RSA|EC|DSA|OPENSSH)\s+PRIVATE\s+KEY"
        )
        foreach ($sp in $secretPatterns) {
            if ($rawContent -match $sp) {
                Write-Error "[VIOLATION: ZERO_SECRETS_LEAK] Potential hardcoded credential or private key detected in '$FilePath'. Mask secrets or use environment variables."
                exit 2
            }
        }
    }
}

# 4. Task Contract Mutation Boundary Check (if contract supplied)
if ($TaskContractPath -and (Test-Path $TaskContractPath)) {
    try {
        $contract = Get-Content -Path $TaskContractPath -Raw | ConvertFrom-Json
        if ($contract.allowed_paths -and $contract.allowed_paths.Count -gt 0) {
            $isAllowed = $false
            foreach ($allowed in $contract.allowed_paths) {
                $normAllowed = $allowed.Replace("\", "/")
                if ($normAllowed.EndsWith("/**")) {
                    $prefix = $normAllowed.Substring(0, $normAllowed.Length - 3)
                    if ($resolvedPath.StartsWith($prefix)) { $isAllowed = $true; break }
                } elseif ($resolvedPath -like "*$normAllowed*") {
                    $isAllowed = $true
                    break
                }
            }
            if (-not $isAllowed) {
                Write-Error "[VIOLATION: MUTATION_BOUNDARY_EXCEEDED] Path '$FilePath' is outside authorized allowed_paths in task contract."
                exit 3
            }
        }
    } catch {
        Write-Error "[VIOLATION: CONTRACT_SCHEMA_INVALID] Could not parse task contract at '$TaskContractPath' (Fail-Closed): $_"
        exit 4
    }
}

Write-Host "[GUARD_PASS] Pre-tool guard passed for '$FilePath'."
exit 0
