<#
.SYNOPSIS
    Deterministic Pre-Tool Guardrail Hook (Harness v2 Native Antigravity Adapter)
.DESCRIPTION
    Enforces repository root security invariants, credential safety (Zero Secrets),
    run_command capability boundaries (--no-verify, --release, protected file shell writes),
    immutable files, frozen acceptance tests, preflight receipt lock, and Red Line #2
    (both tests/*.rs and inline #[cfg(test)] blocks in src/*.rs).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$FilePath = "",

    [Parameter(Mandatory = $false)]
    [ValidateSet("edit", "create", "delete")]
    [string]$Action = "edit",

    [Parameter(Mandatory = $false)]
    [string]$TaskContractPath = "",

    [Parameter(Mandatory = $false)]
    [string]$ProposedContent = "",

    [Parameter(Mandatory = $false)]
    [string]$RepoRoot = "",

    [Parameter(Mandatory = $false)]
    [string[]]$ManagedRoots = @(),

    [Parameter(Mandatory = $false)]
    [switch]$AntigravityJson
)

$ErrorActionPreference = "Stop"
$jsonMode = [bool]$AntigravityJson

function Sanitize-GuardMessage {
    param(
        [string]$RawMessage,
        [int]$MaxChars = 500
    )
    if ([string]::IsNullOrEmpty($RawMessage) -or $MaxChars -le 0) { return "" }
    $s = $RawMessage
    $s = [regex]::Replace($s, '(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)', '[REDACTED_PEM_KEY]')
    $s = [regex]::Replace($s, '(?i)((?:postgresql|postgres|rediss?|mysql|amqps?|mongodb(?:\+srv)?|https?)://[^/\s:@]+):[^@\s/]+@', '$1:[REDACTED]@')
    $s = [regex]::Replace($s, '(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._\-+/=]+', '$1 [REDACTED]')
    $s = [regex]::Replace($s, '(?i)\bbot\d{5,}:[A-Za-z0-9._\-+/=]{8,}', 'bot[REDACTED]')
    $s = [regex]::Replace($s, '\b(?:AIza|AQ\.|ya29\.|gh[pousr]_|glpat-|sk-|xoxb-)[A-Za-z0-9._\-+/=]{8,}', '[REDACTED]')
    $s = [regex]::Replace($s, '\bAKIA[A-Z0-9]{12,}', '[REDACTED]')
    $s = [regex]::Replace($s, '(?i)\b(client_secret|access_token|refresh_token|private_key|auth_token|signature|password|api_key|apikey|secret|token|key)=[^\s&"'',;)\]\}>]+', '$1=[REDACTED]')
    if ($s.Length -gt $MaxChars) {
        $suffix = " ...[TRUNCATED]"
        if ($MaxChars -le $suffix.Length) { return $s.Substring(0, $MaxChars) }
        return $s.Substring(0, $MaxChars - $suffix.Length) + $suffix
    }
    return $s
}

function Exit-GuardDeny {
    param(
        [string]$Code,
        [string]$Reason,
        [int]$CliExitCode = 1,
        [bool]$JsonMode = $false
    )
    $fullReason = "[$Code] $Reason"
    if ($JsonMode) {
        $resp = @{
            decision = "deny"
            reason   = $fullReason
        } | ConvertTo-Json -Compress
        [Console]::Out.WriteLine($resp)
        exit 0
    } else {
        Write-Error $fullReason
        exit $CliExitCode
    }
}

function Exit-GuardAllow {
    param([bool]$JsonMode = $false)
    if ($JsonMode) {
        [Console]::Out.WriteLine('{"decision":"allow"}')
    }
    exit 0
}

try {

# Dynamically resolve ManagedRoots from rust_runtime_registry.json when not explicitly supplied
if (-not $ManagedRoots -or $ManagedRoots.Count -eq 0) {
    $resolvedRoots = New-Object System.Collections.Generic.List[string]
    try {
        $hookRepoRoot = (Get-Item $PSScriptRoot).Parent.Parent.FullName
        $registryCandidates = @(
            (Join-Path $hookRepoRoot "harness\config\rust_runtime_registry.json"),
            "D:\harness-flow\harness\config\rust_runtime_registry.json"
        )
        foreach ($regPath in $registryCandidates) {
            if (Test-Path -LiteralPath $regPath) {
                $regObj = Get-Content -LiteralPath $regPath -Raw | ConvertFrom-Json
                if ($regObj -and $regObj.registered_projects) {
                    foreach ($proj in $regObj.registered_projects) {
                        $pStr = [string]$proj
                        $pNorm = $pStr.Replace('\', '/').ToLowerInvariant()
                        # Never add Zero-Touch read-only legacy baseline nautilus-v2 to writable ManagedRoots
                        if ($pNorm -match '(^|/)nautilus-v2($|/)' -and $pNorm -notmatch 'nautilus-rust-v2') {
                            continue
                        }
                        if (-not [string]::IsNullOrWhiteSpace($pStr) -and -not $resolvedRoots.Contains($pStr)) {
                            $resolvedRoots.Add($pStr)
                        }
                    }
                    break
                }
            }
        }
    } catch {
        # Fallback to canonical defaults below
    }
    if ($resolvedRoots.Count -eq 0) {
        $ManagedRoots = @("D:/nautilus-rust-v2", "D:/harness-flow")
    } else {
        $ManagedRoots = $resolvedRoots.ToArray()
    }
}

function Normalize-ForwardPath {
    param([string]$PathStr)
    if ([string]::IsNullOrWhiteSpace($PathStr)) { return "" }
    $norm = $PathStr.Replace("\", "/")
    while ($norm.Length -gt 1 -and $norm.EndsWith("/") -and -not $norm.EndsWith(":/")) {
        $norm = $norm.TrimEnd("/")
    }
    return $norm
}

function Test-WorktreeDirName {
    param([string]$DirPath)
    if ([string]::IsNullOrWhiteSpace($DirPath)) { return $false }
    $parent = Split-Path -Path $DirPath -Parent
    if ([string]::IsNullOrWhiteSpace($parent)) { return $false }
    $parentLeaf = Split-Path -Path $parent -Leaf
    return $parentLeaf.Equals(".worktrees", [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-FrozenTestPathsFromContract {
    param([object]$ContractObj)
    $frozen = New-Object System.Collections.Generic.List[string]
    if ($null -eq $ContractObj) { return $frozen }
    if ($ContractObj.PSObject.Properties.Match("frozen_test_hashes").Count -gt 0 -and $null -ne $ContractObj.frozen_test_hashes) {
        if ($ContractObj.frozen_test_hashes -is [System.Collections.IEnumerable] -and -not ($ContractObj.frozen_test_hashes -is [string])) {
            foreach ($item in $ContractObj.frozen_test_hashes) {
                if ($item -is [string] -and -not [string]::IsNullOrWhiteSpace($item)) {
                    $frozen.Add((Normalize-ForwardPath $item))
                } elseif ($item -and $item.PSObject.Properties.Match("path").Count -gt 0) {
                    $frozen.Add((Normalize-ForwardPath ([string]$item.path)))
                }
            }
        } else {
            foreach ($prop in $ContractObj.frozen_test_hashes.PSObject.Properties) {
                if (-not [string]::IsNullOrWhiteSpace($prop.Name)) {
                    $frozen.Add((Normalize-ForwardPath $prop.Name))
                }
            }
        }
    }
    if ($ContractObj.PSObject.Properties.Match("frozen_acceptance_tests").Count -gt 0 -and $null -ne $ContractObj.frozen_acceptance_tests) {
        foreach ($item in $ContractObj.frozen_acceptance_tests) {
            if ($item -is [string] -and -not [string]::IsNullOrWhiteSpace($item)) {
                $frozen.Add((Normalize-ForwardPath $item))
            } elseif ($item -and $item.PSObject.Properties.Match("path").Count -gt 0) {
                $frozen.Add((Normalize-ForwardPath ([string]$item.path)))
            } elseif ($item -and $item.PSObject.Properties.Match("file_path").Count -gt 0) {
                $frozen.Add((Normalize-ForwardPath ([string]$item.file_path)))
            }
        }
    }
    return $frozen
}

function Test-RunCommandSafety {
    param(
        [string]$CommandLine,
        [string]$AnchorDir
    )
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }

    # 1. Block unauthorized release build / release binary packaging (Red Line #1)
    if ($CommandLine -match '(?i)\bcargo\s+build\b[^\r\n]*--release\b' -or
        $CommandLine -match '(?i)--build-release-binary\b') {
        return @{
            Code   = "RED_LINE_1_RELEASE_BUILD_FORBIDDEN"
            Reason = "Command attempts release build or NRH binary packaging without explicit Owner authorization."
        }
    }

    # 2. Block bypassing Git hooks (--no-verify / commit -n / core.hooksPath) within a single shell command segment
    if ($CommandLine -match '(?i)\bgit\b[^;\r\n|&]*\b(commit|merge)\b[^;\r\n|&]*--no-verify\b' -or
        $CommandLine -match '(?i)\bgit\b[^;\r\n|&]*\bcommit\b[^;\r\n|&]*\s-n(?:\s|;|\||&|$)' -or
        $CommandLine -match '(?i)\bgit\b[^;\r\n|&]*\s-c\s*["'']?core\.hooksPath\s*=' -or
        $CommandLine -match '(?i)\bgit\b[^;\r\n|&]*--config-env\s*=?\s*["'']?core\.hooksPath\b' -or
        $CommandLine -match '(?i)\bgit\b[^;\r\n|&]*\bconfig\b(?![^;\r\n|&]*--(?:get|list|show-origin)\b)[^;\r\n|&]*\bcore\.hooksPath\b') {
        return @{
            Code   = "GIT_HOOK_BYPASS_FORBIDDEN"
            Reason = "Bypassing Git hooks via --no-verify or core.hooksPath override is strictly forbidden."
        }
    }

    # 2b. Block PowerShell encoded command bypasses (-enc / -encodedcommand / -ec / -e) (`REQ-WT78A-08`)
    if ($CommandLine -match '(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^;\r\n|&]*\s-(?:ec|e|en|enc(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)(?:\s+|=)["'']?[A-Za-z0-9+/=]{4,}["'']?') {
        return @{
            Code   = "SHELL_ENCODED_BYPASS_FORBIDDEN"
            Reason = "Encoded PowerShell commands (-enc/-encodedcommand/-ec/-e) are strictly forbidden."
        }
    }

    # 3. Block shell write/overwrite into protected governance, attestation, or frozen test files
    $hasShellWriteOp = (
        $CommandLine -match '(?i)\b(Set-Content|Out-File|Add-Content|Copy-Item|Move-Item|Remove-Item|sc|ac|cp|mv|rm|ri|tee)\b' -or
        $CommandLine -match '(?i)\[(?:System\.)?IO\.File\]::WriteAll(?:Text|Lines|Bytes)' -or
        $CommandLine -match '(^|[^2])>>?\s*[^\s&|]'
    )
    if ($hasShellWriteOp) {
        $protectedRegexes = @(
            '(?i)(^|[\\/\s"''=])AGENTS\.md(\b|["''\s;]|$)',
            '(?i)migration_ssot_registry\.json',
            '(?i)reviewer_attestation_[^\s"''`;|&]*\.json',
            '(?i)preflight_receipt_[^\s"''`;|&]*\.json',
            '(?i)c3_transcript_[^\s"''`;|&]*\.log',
            '(?i)c3_rounds_[^\s"''`;|&]*\.jsonl',
            '(?i)c3_bundle_[^\s"''`;|&]*\.md',
            '(?i)last_verify_receipt\.json',
            '(?i)frozen_test_hashes',
            '(?i)(^|[\\/\s"''=])task_contract\.json(\b|["''\s;]|$)'
        )
        foreach ($pr in $protectedRegexes) {
            if ($CommandLine -match $pr) {
                return @{
                    Code   = "SHELL_WRITE_PROTECTED_FILE_FORBIDDEN"
                    Reason = "Shell command attempts to write or mutate a protected governance/attestation/frozen file matching '$pr'."
                }
            }
        }

        # Check frozen test paths declared in local task_contract.json if present
        if (-not [string]::IsNullOrWhiteSpace($AnchorDir)) {
            $probeContract = Join-Path $AnchorDir "task_contract.json"
            if (Test-Path -LiteralPath $probeContract) {
                try {
                    $cObj = Get-Content -LiteralPath $probeContract -Raw | ConvertFrom-Json
                    $frozenPaths = Get-FrozenTestPathsFromContract -ContractObj $cObj
                    foreach ($fp in $frozenPaths) {
                        $leaf = Split-Path -Path $fp -Leaf
                        if (-not [string]::IsNullOrWhiteSpace($leaf) -and $CommandLine -match [regex]::Escape($leaf)) {
                            return @{
                                Code   = "SHELL_WRITE_FROZEN_TEST_FORBIDDEN"
                                Reason = "Shell command attempts to mutate frozen acceptance test '$fp'."
                            }
                        }
                    }
                } catch {
                    # Ignore contract parse failures during run_command inspection
                }
            }
        }
    }

    return $null
}

function Get-RustTestRegionLineFlags {
    param([string]$RustSource)
    $lines = $RustSource -split "\r?\n"
    $flags = New-Object bool[] $lines.Count
    $inTestBlock = $false
    $pendingCfgTest = $false
    $braceDepth = 0
    $testStartDepth = -1

    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        $trimmed = $line.Trim()

        if (-not $inTestBlock) {
            if ($trimmed -match '^#\[cfg\(test\)\]' -or $trimmed -match '^#\[test\]') {
                $pendingCfgTest = $true
                $flags[$i] = $true
            }
        }

        # Strip simple line comments and quoted strings for accurate brace counting
        $clean = [regex]::Replace($line, '"(?:\\.|[^"\\])*"', '""')
        $commentIdx = $clean.IndexOf("//")
        if ($commentIdx -ge 0) {
            $clean = $clean.Substring(0, $commentIdx)
        }

        $opens = ([regex]::Matches($clean, '\{')).Count
        $closes = ([regex]::Matches($clean, '\}')).Count

        if ($pendingCfgTest -and -not $inTestBlock) {
            $flags[$i] = $true
            if ($opens -gt 0) {
                $inTestBlock = $true
                $pendingCfgTest = $false
                $testStartDepth = $braceDepth
            } elseif ($trimmed -match ';$') {
                $pendingCfgTest = $false
            }
        } elseif ($inTestBlock) {
            $flags[$i] = $true
        }

        $braceDepth += ($opens - $closes)
        if ($braceDepth -lt 0) { $braceDepth = 0 }

        if ($inTestBlock -and $braceDepth -le $testStartDepth) {
            $inTestBlock = $false
            $testStartDepth = -1
        }
    }

    return $flags
}

function Test-EditTouchesInlineRustTest {
    param(
        [string]$FullPath,
        [string]$TargetSnippet
    )
    if ([string]::IsNullOrWhiteSpace($TargetSnippet)) { return $false }
    if ($TargetSnippet -match '#\[cfg\(test\)\]|#\[test\]') { return $true }
    if (-not (Test-Path -LiteralPath $FullPath)) { return $false }

    $fileContent = Get-Content -LiteralPath $FullPath -Raw -ErrorAction SilentlyContinue
    if ([string]::IsNullOrEmpty($fileContent)) { return $false }

    $normFile = $fileContent.Replace("`r`n", "`n")
    $normTarget = $TargetSnippet.Replace("`r`n", "`n")
    $idx = $normFile.IndexOf($normTarget, [System.StringComparison]::Ordinal)
    if ($idx -lt 0) { return $false }

    $prefix = $normFile.Substring(0, $idx)
    $startLine = ($prefix -split "`n").Count - 1
    $spanLines = ($normTarget -split "`n").Count
    $endLine = $startLine + $spanLines - 1

    $flags = Get-RustTestRegionLineFlags -RustSource $normFile
    for ($l = $startLine; $l -le $endLine -and $l -lt $flags.Count; $l++) {
        if ($flags[$l]) { return $true }
    }
    return $false
}

function Resolve-RootAndContract {
    param(
        [string]$TargetFullPath,
        [string]$ExplicitRoot,
        [string]$ExplicitContract
    )

    if (-not [string]::IsNullOrWhiteSpace($ExplicitContract)) {
        if (-not (Test-Path -LiteralPath $ExplicitContract)) {
            return @{ Error = "MISSING_TASK_CONTRACT"; Message = "Explicit TaskContractPath not found: '$ExplicitContract'." }
        }
        $contractFull = [System.IO.Path]::GetFullPath($ExplicitContract)
        $rootDir = if (-not [string]::IsNullOrWhiteSpace($ExplicitRoot)) {
            [System.IO.Path]::GetFullPath($ExplicitRoot)
        } else {
            Split-Path -Path $contractFull -Parent
        }
        return @{ Root = $rootDir; Contract = $contractFull; Error = $null }
    }

    if (-not [string]::IsNullOrWhiteSpace($env:HARNESS_TASK_CONTRACT_PATH)) {
        if (-not (Test-Path -LiteralPath $env:HARNESS_TASK_CONTRACT_PATH)) {
            return @{ Error = "MISSING_TASK_CONTRACT"; Message = "HARNESS_TASK_CONTRACT_PATH not found: '$($env:HARNESS_TASK_CONTRACT_PATH)'." }
        }
        $contractFull = [System.IO.Path]::GetFullPath($env:HARNESS_TASK_CONTRACT_PATH)
        $rootDir = if (-not [string]::IsNullOrWhiteSpace($ExplicitRoot)) {
            [System.IO.Path]::GetFullPath($ExplicitRoot)
        } else {
            Split-Path -Path $contractFull -Parent
        }
        return @{ Root = $rootDir; Contract = $contractFull; Error = $null }
    }

    $boundRoot = if (-not [string]::IsNullOrWhiteSpace($ExplicitRoot)) {
        [System.IO.Path]::GetFullPath($ExplicitRoot)
    } else {
        $null
    }

    $probe = Split-Path -Path $TargetFullPath -Parent
    while (-not [string]::IsNullOrWhiteSpace($probe)) {
        $isGitOrWorktreeRoot = (
            (Test-Path -LiteralPath (Join-Path $probe ".git")) -or
            (Test-WorktreeDirName -DirPath $probe) -or
            ($boundRoot -and $probe.Equals($boundRoot, [System.StringComparison]::OrdinalIgnoreCase))
        )
        $candidateContract = Join-Path $probe "task_contract.json"
        if ((Test-Path -LiteralPath $candidateContract) -and $isGitOrWorktreeRoot) {
            $resolvedRoot = if ($boundRoot) { $boundRoot } else { $probe }
            return @{ Root = $resolvedRoot; Contract = $candidateContract; Error = $null }
        }
        # Never cross out of a .worktrees/<wt> directory to parent repo's task_contract.json
        if (Test-WorktreeDirName -DirPath $probe) {
            return @{ Error = "MISSING_TASK_CONTRACT"; Message = "Worktree '$probe' lacks local task_contract.json; cross-worktree fallback is forbidden." }
        }
        if ($boundRoot -and $probe.Equals($boundRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
            return @{ Error = "MISSING_TASK_CONTRACT"; Message = "No task_contract.json found within bounded root '$boundRoot'." }
        }
        if (Test-Path -LiteralPath (Join-Path $probe ".git")) {
            return @{ Error = "MISSING_TASK_CONTRACT"; Message = "No task_contract.json found within repository root '$probe'." }
        }
        $parent = Split-Path -Path $probe -Parent
        if ($parent -eq $probe) { break }
        $probe = $parent
    }

    return @{ Error = "MISSING_TASK_CONTRACT"; Message = "Unable to locate task_contract.json for target '$TargetFullPath'." }
}

function Assert-NoReparsePointsInAncestors {
    param(
        [string]$RootFull,
        [string]$TargetFull
    )
    $normRoot = (Normalize-ForwardPath $RootFull).TrimEnd("/")
    $normTarget = Normalize-ForwardPath $TargetFull
    if (-not $normTarget.StartsWith("$normRoot/", [System.StringComparison]::OrdinalIgnoreCase)) {
        return "Target '$normTarget' is outside bounded root '$normRoot'."
    }
    $rel = $normTarget.Substring($normRoot.Length + 1)
    $parts = $rel.Split("/", [System.StringSplitOptions]::RemoveEmptyEntries)
    $cursor = $RootFull
    if (Test-Path -LiteralPath $cursor) {
        $rootItem = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($rootItem -and ($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            return "Root directory '$cursor' is a symlink/junction (ReparsePoint)."
        }
    }
    foreach ($part in $parts) {
        $cursor = Join-Path $cursor $part
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
            if ($item -and ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                return "Symlink/junction (ReparsePoint) forbidden along target path: '$cursor'."
            }
        }
    }
    return $null
}

function Test-AllowedPathMatch {
    param(
        [string]$RelPath,
        [string]$AllowedPattern
    )
    $normAllowed = Normalize-ForwardPath $AllowedPattern
    while ($normAllowed.StartsWith("./")) {
        $normAllowed = $normAllowed.Substring(2)
    }
    if ([string]::IsNullOrWhiteSpace($normAllowed)) { return $false }
    if ($normAllowed -match '(^|/)\.\.(/|$)') { return $false }

    if ($normAllowed.EndsWith("/**")) {
        # Preserve trailing '/' so 'crates/module-a/**' never matches 'crates/module-a-evil/file.rs'
        $dirPrefix = $normAllowed.Substring(0, $normAllowed.Length - 2)
        return $RelPath.StartsWith($dirPrefix, [System.StringComparison]::OrdinalIgnoreCase)
    }

    if ($normAllowed.Contains("*") -or $normAllowed.Contains("?")) {
        $escaped = [regex]::Escape($normAllowed)
        $escaped = $escaped.Replace("\*\*", ".*").Replace("\*", "[^/]*").Replace("\?", "[^/]")
        return [regex]::IsMatch($RelPath, "^$escaped$", [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }

    return $RelPath.Equals($normAllowed, [System.StringComparison]::OrdinalIgnoreCase)
}

function Test-ZeroSecrets {
    param(
        [string]$ActionKind,
        [string]$ProposedText,
        [string]$FullTargetPath
    )
    if ($ActionKind -eq "delete") { return $null }
    $contentToScan = $ProposedText
    if ([string]::IsNullOrEmpty($contentToScan) -and (Test-Path -LiteralPath $FullTargetPath)) {
        $contentToScan = Get-Content -LiteralPath $FullTargetPath -Raw -ErrorAction SilentlyContinue
    }
    if ([string]::IsNullOrEmpty($contentToScan)) { return $null }

    $secretPatterns = @(
        "(?i)(api[_-]?key|secret_key|private_key|auth_token|password)\s*[:=]\s*['""][a-zA-Z0-9_\-\.]{16,}['""]",
        "(?i)(postgres|postgresql|redis|mysql)://(?!\{)[a-zA-Z0-9_\-]+:(?!\*+@|\{|<)[^@\{\}\s]+@[a-zA-Z0-9_\-\.]+",
        "(?i)BEGIN\s+(RSA|EC|DSA|OPENSSH)\s+PRIVATE\s+KEY",
        "\bAKIA[0-9A-Z]{16}\b",
        "\bghp_[A-Za-z0-9]{36}\b",
        "\bglpat-[A-Za-z0-9_\-]{20,}\b",
        "\bsk-[A-Za-z0-9]{20,}\b",
        "\bAIza[0-9A-Za-z_\-]{35}\b"
    )
    foreach ($sp in $secretPatterns) {
        if ($contentToScan -match $sp) {
            return $sp
        }
    }
    return $null
}

# 0. Antigravity CLI Stdin JSON Ingestion (when -FilePath omitted)
$stdinCwd = ""
$ProposedTargetText = ""
if ([string]::IsNullOrWhiteSpace($FilePath) -and [Console]::IsInputRedirected) {
    $stdinRaw = [Console]::In.ReadToEnd()
    if (-not [string]::IsNullOrWhiteSpace($stdinRaw)) {
        $jsonMode = $true
        try {
            $hookPayload = $stdinRaw | ConvertFrom-Json
        } catch {
            Exit-GuardDeny -Code "MALFORMED_HOOK_PAYLOAD" -Reason "Failed to parse stdin JSON payload: $($_.Exception.Message)" -JsonMode $true
        }

        if ($hookPayload.PSObject.Properties.Match("cwd").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$hookPayload.cwd)) {
            $stdinCwd = [string]$hookPayload.cwd
        } elseif ($hookPayload.PSObject.Properties.Match("workspacePaths").Count -gt 0 -and $hookPayload.workspacePaths -and $hookPayload.workspacePaths.Count -gt 0) {
            $stdinCwd = [string]$hookPayload.workspacePaths[0]
        }

        $toolName = ""
        if ($hookPayload.toolCall -and $hookPayload.toolCall.name) {
            $toolName = [string]$hookPayload.toolCall.name
        } elseif ($hookPayload.tool_name) {
            $toolName = [string]$hookPayload.tool_name
        }

        $toolArgs = if ($hookPayload.toolCall -and $hookPayload.toolCall.args) { $hookPayload.toolCall.args } else { $hookPayload.tool_input }

        # 0.1 run_command safety inspection (`GAP-H2`)
        if ($toolName.ToLowerInvariant() -eq "run_command") {
            $cmdLine = ""
            if ($null -ne $toolArgs) {
                foreach ($cmdProp in @("CommandLine", "commandLine", "command", "Command")) {
                    if ($toolArgs.PSObject.Properties.Match($cmdProp).Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$toolArgs.$cmdProp)) {
                        $cmdLine = [string]$toolArgs.$cmdProp
                        break
                    }
                }
            }
            $cmdViolation = Test-RunCommandSafety -CommandLine $cmdLine -AnchorDir $stdinCwd
            if ($null -ne $cmdViolation) {
                Exit-GuardDeny -Code $cmdViolation.Code -Reason $cmdViolation.Reason -CliExitCode 6 -JsonMode $true
            }
            Exit-GuardAllow -JsonMode $true
        }

        $mutationTools = @("write_file", "write_to_file", "edit_file", "replace_file_content", "multi_replace_file_content", "delete_file")
        if ([string]::IsNullOrWhiteSpace($toolName) -or ($mutationTools -notcontains $toolName.ToLowerInvariant())) {
            Exit-GuardAllow -JsonMode $true
        }

        if ($null -eq $toolArgs) {
            Exit-GuardDeny -Code "MISSING_TOOL_ARGS" -Reason "Mutation tool '$toolName' invoked without args." -JsonMode $true
        }

        foreach ($propName in @("Path", "TargetFile", "FilePath", "file_path", "path")) {
            if ($toolArgs.PSObject.Properties.Match($propName).Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$toolArgs.$propName)) {
                $FilePath = [string]$toolArgs.$propName
                break
            }
        }
        if ([string]::IsNullOrWhiteSpace($FilePath)) {
            Exit-GuardDeny -Code "MISSING_FILE_PATH" -Reason "Mutation tool '$toolName' did not supply a target file path." -JsonMode $true
        }

        $Action = switch ($toolName.ToLowerInvariant()) {
            "delete_file"   { "delete" }
            "write_file"    { "create" }
            "write_to_file" { "create" }
            default         { "edit" }
        }

        $targetFragments = New-Object System.Collections.Generic.List[string]
        foreach ($tProp in @("Target", "TargetContent")) {
            if ($toolArgs.PSObject.Properties.Match($tProp).Count -gt 0 -and $null -ne $toolArgs.$tProp) {
                $targetFragments.Add([string]$toolArgs.$tProp)
            }
        }
        $contentFragments = New-Object System.Collections.Generic.List[string]
        foreach ($cProp in @("Content", "Replacement", "ReplacementContent", "CodeContent")) {
            if ($toolArgs.PSObject.Properties.Match($cProp).Count -gt 0 -and $null -ne $toolArgs.$cProp) {
                $contentFragments.Add([string]$toolArgs.$cProp)
            }
        }
        if ($toolArgs.PSObject.Properties.Match("ReplacementChunks").Count -gt 0 -and $null -ne $toolArgs.ReplacementChunks) {
            foreach ($chunk in $toolArgs.ReplacementChunks) {
                if ($chunk.TargetContent) { $targetFragments.Add([string]$chunk.TargetContent) }
                if ($chunk.ReplacementContent) {
                    $contentFragments.Add([string]$chunk.ReplacementContent)
                }
            }
        }
        if ($toolArgs.PSObject.Properties.Match("Edits").Count -gt 0 -and $null -ne $toolArgs.Edits) {
            foreach ($ed in $toolArgs.Edits) {
                if ($ed.PSObject.Properties.Match("Target").Count -gt 0 -and $null -ne $ed.Target) {
                    $targetFragments.Add([string]$ed.Target)
                } elseif ($ed.PSObject.Properties.Match("target").Count -gt 0 -and $null -ne $ed.target) {
                    $targetFragments.Add([string]$ed.target)
                }
                if ($ed.PSObject.Properties.Match("Replacement").Count -gt 0 -and $null -ne $ed.Replacement) {
                    $contentFragments.Add([string]$ed.Replacement)
                } elseif ($ed.PSObject.Properties.Match("replacement").Count -gt 0 -and $null -ne $ed.replacement) {
                    $contentFragments.Add([string]$ed.replacement)
                }
            }
        }
        $ProposedTargetText = [string]::Join("`n", $targetFragments)
        if ($contentFragments.Count -gt 0 -and [string]::IsNullOrWhiteSpace($ProposedContent)) {
            $ProposedContent = [string]::Join("`n", $contentFragments)
        }
    }
}

if ([string]::IsNullOrWhiteSpace($FilePath)) {
    Exit-GuardDeny -Code "MISSING_FILE_PATH" -Reason "No FilePath provided via parameter or Antigravity stdin JSON." -JsonMode $jsonMode
}

# 1. Pre-Resolution Path Traversal & Null-Byte Rejection
if ($FilePath.IndexOf([char]0) -ge 0) {
    Exit-GuardDeny -Code "INVALID_PATH_NULL_BYTE" -Reason "Null byte detected in target path." -JsonMode $jsonMode
}
if ($FilePath -match '(^|[\\/])\.\.([\\/]|$)') {
    Exit-GuardDeny -Code "PATH_TRAVERSAL_FORBIDDEN" -Reason "Relative parent traversal '..' is forbidden in '$FilePath'." -JsonMode $jsonMode
}

# 2. Canonical Path Resolution (prefer explicit RepoRoot, then stdin.cwd/workspacePaths because Antigravity sets hook CWD to .agents/)
$baseAnchor = if (-not [string]::IsNullOrWhiteSpace($RepoRoot)) {
    [System.IO.Path]::GetFullPath($RepoRoot)
} elseif (-not [string]::IsNullOrWhiteSpace($TaskContractPath) -and (Test-Path -LiteralPath $TaskContractPath)) {
    Split-Path -Path ([System.IO.Path]::GetFullPath($TaskContractPath)) -Parent
} elseif (-not [string]::IsNullOrWhiteSpace($stdinCwd)) {
    [System.IO.Path]::GetFullPath($stdinCwd)
} else {
    $PWD.Path
}

$combinedTarget = if ([System.IO.Path]::IsPathRooted($FilePath)) {
    $FilePath
} else {
    Join-Path $baseAnchor $FilePath
}

try {
    $fullTargetPath = [System.IO.Path]::GetFullPath($combinedTarget)
} catch {
    Exit-GuardDeny -Code "INVALID_CANONICAL_PATH" -Reason "Cannot canonicalize path '$FilePath': $($_.Exception.Message)" -JsonMode $jsonMode
}

$normFullTarget = Normalize-ForwardPath $fullTargetPath

# 2.5 Antigravity Global Scope Filter (allow artifacts/scratch/external repos; enforce main vs .worktrees in managed repos)
$inManagedRepoRoot = $null
if ($AntigravityJson -and [string]::IsNullOrWhiteSpace($TaskContractPath) -and [string]::IsNullOrWhiteSpace($RepoRoot)) {
    foreach ($mr in $ManagedRoots) {
        $normMr = (Normalize-ForwardPath ([System.IO.Path]::GetFullPath($mr))).TrimEnd("/")
        if ($normFullTarget.StartsWith("$normMr/", [System.StringComparison]::OrdinalIgnoreCase)) {
            $inManagedRepoRoot = [System.IO.Path]::GetFullPath($mr)
            break
        }
    }
    if (-not $inManagedRepoRoot) {
        Exit-GuardAllow -JsonMode $jsonMode
    }
}

$immutablePatterns = @(
    "^AGENTS\.md$",
    "^\.agents/rules/ssot-and-atlas-governance\.md$",
    "^\.agents/rules/credential-safety\.md$",
    "^phase_registry\.md$",
    "(^|/)task_contract\.json$",
    "^docs/architecture/migration_ssot_registry\.json$",
    "^docs/reports/reviewer_attestation_.*\.json$",
    "^docs/reports/preflight_receipt_.*\.json$",
    "^\.harness/c3_transcript_.*\.log$",
    "^\.harness/c3_rounds_.*\.jsonl$",
    "^\.harness/c3_bundle_.*\.md$",
    "^\.harness/last_verify_receipt\.json$"
)

# 2.6 Main-branch vs Worktree distinction in Antigravity global mode
if ($inManagedRepoRoot) {
    $normManaged = (Normalize-ForwardPath $inManagedRepoRoot).TrimEnd("/")
    $mainRel = $normFullTarget.Substring($normManaged.Length + 1)
    $isInsideWorktree = $mainRel.StartsWith(".worktrees/", [System.StringComparison]::OrdinalIgnoreCase)

    if (-not $isInsideWorktree) {
        $reparseMain = Assert-NoReparsePointsInAncestors -RootFull $inManagedRepoRoot -TargetFull $fullTargetPath
        if ($reparseMain) {
            Exit-GuardDeny -Code "CANONICAL_CONTAINMENT_VIOLATION" -Reason $reparseMain -JsonMode $jsonMode
        }
        foreach ($pattern in $immutablePatterns) {
            if ($mainRel -match $pattern) {
                Exit-GuardDeny -Code "VIOLATION: IMMUTABLE_ROOT_BOUNDARY" -Reason "Attempted mutation on protected governance file '$mainRel'." -JsonMode $jsonMode
            }
        }
        $secretHit = Test-ZeroSecrets -ActionKind $Action -ProposedText $ProposedContent -FullTargetPath $fullTargetPath
        if ($secretHit) {
            Exit-GuardDeny -Code "VIOLATION: ZERO_SECRETS_LEAK" -Reason "Potential hardcoded credential, token, or private key detected for '$mainRel'." -CliExitCode 2 -JsonMode $jsonMode
        }
        # Only SPEC/PLAN authoring (G-2/G-3) is permitted on main; traces/reports/architecture/code must be edited inside .worktrees/<wt>/
        if ($mainRel -match '^docs/(specs|plans)/(SPEC|PLAN)_.*\.md$') {
            Exit-GuardAllow -JsonMode $jsonMode
        }
        Exit-GuardDeny -Code "MAIN_BRANCH_UNCONTRACTED_MUTATION" -Reason "Direct mutation to '$mainRel' on main without an active worktree task_contract.json is blocked; edit inside .worktrees/<wt>/." -CliExitCode 3 -JsonMode $jsonMode
    }
}

# 3. Resolve Effective Worktree Root & Task Contract (Fail-Closed, Zero Cross-Worktree Fallback)
$rc = Resolve-RootAndContract -TargetFullPath $fullTargetPath -ExplicitRoot $RepoRoot -ExplicitContract $TaskContractPath
if ($rc.Error) {
    Exit-GuardDeny -Code $rc.Error -Reason $rc.Message -JsonMode $jsonMode
}
$effectiveRoot = [System.IO.Path]::GetFullPath($rc.Root)
$effectiveContractPath = $rc.Contract

# 4. Symlink / Junction & Containment Verification
$reparseViolation = Assert-NoReparsePointsInAncestors -RootFull $effectiveRoot -TargetFull $fullTargetPath
if ($reparseViolation) {
    Exit-GuardDeny -Code "CANONICAL_CONTAINMENT_VIOLATION" -Reason $reparseViolation -JsonMode $jsonMode
}

$normRoot = (Normalize-ForwardPath $effectiveRoot).TrimEnd("/")
$relPath = $normFullTarget.Substring($normRoot.Length + 1)

# 5. Immutable Root & Attestation Files
foreach ($pattern in $immutablePatterns) {
    if ($relPath -match $pattern) {
        Exit-GuardDeny -Code "VIOLATION: IMMUTABLE_ROOT_BOUNDARY" -Reason "Attempted mutation on protected governance/attestation file '$relPath'." -JsonMode $jsonMode
    }
}

# 6. Zero Secrets Scan
$secretHitWt = Test-ZeroSecrets -ActionKind $Action -ProposedText $ProposedContent -FullTargetPath $fullTargetPath
if ($secretHitWt) {
    Exit-GuardDeny -Code "VIOLATION: ZERO_SECRETS_LEAK" -Reason "Potential hardcoded credential, token, or private key detected for '$relPath'." -CliExitCode 2 -JsonMode $jsonMode
}

# 7. Task Contract Mutation Boundary & Frozen Acceptance Tests Enforcement
try {
    $contract = Get-Content -LiteralPath $effectiveContractPath -Raw | ConvertFrom-Json
} catch {
    Exit-GuardDeny -Code "CORRUPT_TASK_CONTRACT" -Reason "Failed parsing task_contract.json at '$effectiveContractPath': $($_.Exception.Message)" -JsonMode $jsonMode
}

if (-not $contract.allowed_paths -or $contract.allowed_paths.Count -eq 0) {
    Exit-GuardDeny -Code "EMPTY_ALLOWED_PATHS" -Reason "Contract '$effectiveContractPath' declares no allowed_paths (fail-closed)." -JsonMode $jsonMode
}

$frozenTests = Get-FrozenTestPathsFromContract -ContractObj $contract
foreach ($frozenPath in $frozenTests) {
    $normFrozen = $frozenPath.TrimStart("./")
    if ($relPath.Equals($normFrozen, [System.StringComparison]::OrdinalIgnoreCase)) {
        Exit-GuardDeny -Code "FROZEN_TEST_IMMUTABLE" -Reason "Target '$relPath' is locked in frozen_test_hashes/frozen_acceptance_tests and cannot be mutated during G-4 IMPLEMENT." -CliExitCode 5 -JsonMode $jsonMode
    }
}

$isAllowed = $false
foreach ($allowed in $contract.allowed_paths) {
    if (Test-AllowedPathMatch -RelPath $relPath -AllowedPattern ([string]$allowed)) {
        $isAllowed = $true
        break
    }
}

if (-not $isAllowed) {
    $allowedSummary = ($contract.allowed_paths | ForEach-Object { [string]$_ }) -join ", "
    Exit-GuardDeny -Code "VIOLATION: OUT_OF_CONTRACT_BOUNDARY" -Reason "Target '$relPath' is outside allowed_paths [$allowedSummary] of '$effectiveContractPath'." -CliExitCode 3 -JsonMode $jsonMode
}

# 8. Factory Pre-Flight Receipt Lock for production code/SQL/config mutations inside .worktrees/<wt>/ (No env bypass!)
if (Test-WorktreeDirName -DirPath $effectiveRoot) {
    $isProdCodeOrSql = ($relPath -match '^(crates|sql|configs)/') -and ($relPath -notmatch '/tests/')
    if ($isProdCodeOrSql) {
        $wtTaskId = if ($contract.task_id) { [string]$contract.task_id } elseif ($contract.work_package_id) { [string]$contract.work_package_id } else { "" }
        $wtSlug = $wtTaskId.ToLowerInvariant().Replace("-", "")
        if (-not [string]::IsNullOrWhiteSpace($wtSlug)) {
            $pfReceipt = Join-Path $effectiveRoot "docs\reports\preflight_receipt_$wtSlug.json"
            $pfPassed = $false
            if (Test-Path -LiteralPath $pfReceipt) {
                try {
                    $pfObj = Get-Content -LiteralPath $pfReceipt -Raw | ConvertFrom-Json
                    if ($pfObj -and ([string]$pfObj.status -eq "PASS") -and ([string]$pfObj.wt_id).Equals($wtTaskId, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $pfPassed = $true
                    }
                } catch {
                    $pfPassed = $false
                }
            }
            if (-not $pfPassed) {
                Exit-GuardDeny -Code "PREFLIGHT_GATE_REQUIRED" -Reason "Worktree '$wtTaskId' must pass Pre-Flight before editing '$relPath'. Run: D:\harness-flow\harness-rust.cmd --preflight-wt $wtTaskId --repo-root `"$effectiveRoot`"" -CliExitCode 4 -JsonMode $jsonMode
            }
        }
    }
}

# 9. Red Line #2 Guard: block deleting existing test assertions in tests/*.rs AND inline #[cfg(test)] in src/*.rs (edit OR overwrite via write_file; no waiver!)
if ($relPath.EndsWith(".rs", [System.StringComparison]::OrdinalIgnoreCase)) {
    $canonicalAssertMacroRegex = '\b(?:assert(?:_eq|_ne|_f64_bits_eq|_f64_bits_ne|_f64_approx_eq)?|approx_eq)!\s*\('
    $isIntegrationTest = ($relPath -match '(^|/)tests/.*\.rs$')
    if ($Action -eq "edit" -and -not [string]::IsNullOrWhiteSpace($ProposedTargetText)) {
        $touchesInlineTest = (-not $isIntegrationTest) -and (Test-EditTouchesInlineRustTest -FullPath $fullTargetPath -TargetSnippet $ProposedTargetText)
        if ($isIntegrationTest -or $touchesInlineTest) {
            $targetAsserts = ([regex]::Matches($ProposedTargetText, $canonicalAssertMacroRegex)).Count
            $replAsserts = ([regex]::Matches($ProposedContent, $canonicalAssertMacroRegex)).Count
            if ($targetAsserts -gt 0 -and $replAsserts -lt $targetAsserts) {
                Exit-GuardDeny -Code "RED_LINE_2_TEST_ASSERTION_REMOVAL" -Reason "Edit to '$relPath' reduces test assertion count ($targetAsserts -> $replAsserts). Pre-existing tests are ground-truth invariants; consult Owner." -CliExitCode 5 -JsonMode $jsonMode
            }
        }
    } elseif ($Action -eq "create" -and (Test-Path -LiteralPath $fullTargetPath -PathType Leaf) -and -not [string]::IsNullOrEmpty($ProposedContent)) {
        $existingSrc = Get-Content -LiteralPath $fullTargetPath -Raw -ErrorAction SilentlyContinue
        if (-not [string]::IsNullOrEmpty($existingSrc)) {
            $oldAsserts = ([regex]::Matches($existingSrc, $canonicalAssertMacroRegex)).Count
            $newAsserts = ([regex]::Matches($ProposedContent, $canonicalAssertMacroRegex)).Count
            if ($oldAsserts -gt 0 -and $newAsserts -lt $oldAsserts) {
                Exit-GuardDeny -Code "RED_LINE_2_TEST_ASSERTION_REMOVAL" -Reason "Overwrite of existing '$relPath' reduces test assertion count ($oldAsserts -> $newAsserts). Pre-existing tests are ground-truth invariants; consult Owner." -CliExitCode 5 -JsonMode $jsonMode
            }
        }
    }
}

if (-not $jsonMode) {
    Write-Host "[PRE_GUARD_PASS] Mutation authorized for '$relPath' (Action: $Action, Contract: $effectiveContractPath)"
}
Exit-GuardAllow -JsonMode $jsonMode

} catch {
    $errDetail = if ($_.Exception -and -not [string]::IsNullOrWhiteSpace($_.Exception.Message)) {
        $_.Exception.Message
    } else {
        "Unhandled PowerShell exception in pre_tool_guard.ps1"
    }
    $safeErr = Sanitize-GuardMessage -RawMessage $errDetail -MaxChars 500
    Exit-GuardDeny -Code "GUARD_INTERNAL_ERROR" -Reason "Fail-closed pre-tool guard exception: $safeErr" -CliExitCode 1 -JsonMode ([bool]$AntigravityJson -or [bool]$jsonMode)
}
