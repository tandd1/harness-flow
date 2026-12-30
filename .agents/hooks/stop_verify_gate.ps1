<#
.SYNOPSIS
    Antigravity Native Stop Verification Gate (Harness v2)
.DESCRIPTION
    Reads Antigravity Stop hook JSON on stdin and prevents premature completion when
    code/config/sql changes exist without a matching .harness/last_verify_receipt.json
    for the current tree_digest. Always exits 0 with valid camelCase JSON.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

function Sanitize-StopError {
    param([string]$RawMessage)
    if ([string]::IsNullOrWhiteSpace($RawMessage)) { return "unexpected error" }
    $s = $RawMessage
    $s = [regex]::Replace($s, '(?i)((?:postgresql|postgres|rediss?|https?)://[^/\s:@]+):[^@\s/]+@', '$1:[REDACTED]@')
    $s = [regex]::Replace($s, '(?i)\b(password|api_key|apikey|secret|token|key)=[^\s&"'',;)\]\}>]+', '$1=[REDACTED]')
    $s = ($s -replace '[\r\n]+', ' ').Trim()
    if ($s.Length -gt 240) { return $s.Substring(0, 240) + "..." }
    return $s
}

function Write-StopDecision {
    param(
        [string]$Decision,
        [string]$Reason = ""
    )
    if ([string]::IsNullOrWhiteSpace($Reason)) {
        [Console]::Out.WriteLine("{`"decision`":`"$Decision`"}")
    } else {
        $obj = [ordered]@{
            decision = $Decision
            reason   = $Reason
        }
        [Console]::Out.WriteLine(($obj | ConvertTo-Json -Compress))
    }
    exit 0
}

function Resolve-GitRoot {
    param([string]$StartDir)
    if ([string]::IsNullOrWhiteSpace($StartDir)) { return "" }
    $probe = $StartDir
    while (-not [string]::IsNullOrWhiteSpace($probe)) {
        if (Test-Path -LiteralPath (Join-Path $probe ".git")) {
            return $probe
        }
        $parent = Split-Path -Path $probe -Parent
        if ($parent -eq $probe) { break }
        $probe = $parent
    }
    return ""
}

function Test-IsCodeConfigSqlPath {
    param([string]$RelPath)
    $norm = $RelPath.Replace('\', '/').Trim()
    if ([string]::IsNullOrWhiteSpace($norm)) { return $false }
    if ($norm -eq '.agents/harness_runtime_lock.json') { return $false }
    if ($norm -match '^(?i)\.agents/ast_rules/[^/\\]+\.(yml|yaml)$' -and $norm -notmatch '\.\.') { return $false }
    if ($norm -eq 'harness/config/rust_runtime_registry.json') { return $false }
    if ($norm -match '^(docs/|\.harness/|\.cloud-harness/|graphify-out/|\.codegraph/|bin/releases/)') { return $false }
    return ($norm -match '(?i)\.(rs|sql|json|toml|ps1|yml|yaml)$')
}

function Compute-TreeDigest {
    param(
        [string]$GitRoot,
        [string[]]$DirtyCodeRelPaths
    )
    $headTree = (& git -C $GitRoot rev-parse "HEAD^{tree}" 2>$null)
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($headTree)) {
        return "UNKNOWN_TREE"
    }
    $headTree = $headTree.Trim()
    if (-not $DirtyCodeRelPaths -or $DirtyCodeRelPaths.Count -eq 0) {
        return $headTree
    }

    $sha = [System.Security.Cryptography.SHA256]::Create()
    $ms = New-Object System.IO.MemoryStream
    try {
        $utf8 = [System.Text.UTF8Encoding]::new($false)
        $headerBytes = $utf8.GetBytes("$headTree`n")
        $ms.Write($headerBytes, 0, $headerBytes.Length)
        # Sort and deduplicate using Ordinal byte order to match Rust `Vec<String>::sort()` + `dedup()` exactly
        $ordinalSet = New-Object 'System.Collections.Generic.SortedSet[string]' ([System.StringComparer]::Ordinal)
        foreach ($rawRel in $DirtyCodeRelPaths) {
            $norm = $rawRel.Replace('\', '/')
            if (-not [string]::IsNullOrWhiteSpace($norm)) {
                $null = $ordinalSet.Add($norm)
            }
        }
        foreach ($normRel in $ordinalSet) {
            $entryHeader = $utf8.GetBytes("FILE:$normRel`n")
            $ms.Write($entryHeader, 0, $entryHeader.Length)
            $fullFile = Join-Path $GitRoot $normRel
            if (Test-Path -LiteralPath $fullFile -PathType Leaf) {
                $contentBytes = [System.IO.File]::ReadAllBytes($fullFile)
                $ms.Write($contentBytes, 0, $contentBytes.Length)
            } else {
                $deletedBytes = $utf8.GetBytes("<DELETED>")
                $ms.Write($deletedBytes, 0, $deletedBytes.Length)
            }
            $nl = $utf8.GetBytes("`n")
            $ms.Write($nl, 0, $nl.Length)
        }
        $hashBytes = $sha.ComputeHash($ms.ToArray())
        $hex = ([System.BitConverter]::ToString($hashBytes)).Replace("-", "").ToLowerInvariant()
        return "dirty:$hex"
    } finally {
        $ms.Dispose()
        $sha.Dispose()
    }
}

$contActive = $false
$execNum = 0
try {
    $stdinRaw = if ([Console]::IsInputRedirected) { [Console]::In.ReadToEnd() } else { "" }
    if ([string]::IsNullOrWhiteSpace($stdinRaw)) {
        Write-StopDecision -Decision "allow"
    }

    $payload = $stdinRaw | ConvertFrom-Json

    # 1. Allow immediately on non-normal termination reasons
    $termReason = if ($payload.PSObject.Properties.Match("terminationReason").Count -gt 0) { [string]$payload.terminationReason } else { "NO_TOOL_CALL" }
    if (-not [string]::IsNullOrWhiteSpace($termReason) -and $termReason -ne "NO_TOOL_CALL") {
        Write-StopDecision -Decision "allow"
    }

    # 2. Anti-loop guard: allow after 2 continuations in the same turn
    $contActive = ($payload.PSObject.Properties.Match("continuationActive").Count -gt 0) -and ([bool]$payload.continuationActive)
    $execNum = if ($payload.PSObject.Properties.Match("executionNum").Count -gt 0 -and $null -ne $payload.executionNum) { [int]$payload.executionNum } else { 0 }
    if ($contActive -and $execNum -ge 2) {
        Write-StopDecision -Decision "allow"
    }

    $anchorDir = ""
    if ($payload.PSObject.Properties.Match("cwd").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$payload.cwd)) {
        $anchorDir = [string]$payload.cwd
    } elseif ($payload.PSObject.Properties.Match("workspacePaths").Count -gt 0 -and $payload.workspacePaths -and $payload.workspacePaths.Count -gt 0) {
        $anchorDir = [string]$payload.workspacePaths[0]
    }

    $gitRoot = Resolve-GitRoot -StartDir $anchorDir
    if ([string]::IsNullOrWhiteSpace($gitRoot)) {
        Write-StopDecision -Decision "allow"
    }

    # 3. Inspect git status for dirty code/config/sql mutations
    $porcelain = @(& git -C $gitRoot status --porcelain --untracked-files=all 2>$null)
    if ($LASTEXITCODE -ne 0) {
        Write-StopDecision -Decision "allow"
    }

    $dirtyCodeFiles = New-Object System.Collections.Generic.List[string]
    foreach ($line in $porcelain) {
        if ([string]::IsNullOrWhiteSpace($line) -or $line.Length -lt 4) { continue }
        $rel = $line.Substring(3).Trim().Trim('"')
        if ($rel -match ' -> ') {
            $rel = ($rel -split ' -> ')[-1].Trim().Trim('"')
        }
        if (Test-IsCodeConfigSqlPath -RelPath $rel) {
            if (-not $dirtyCodeFiles.Contains($rel)) {
                $dirtyCodeFiles.Add($rel)
            }
        }
    }

    # Also check session_verify_state.json for mutations in this conversation that may already be committed or dirty
    $convId = if ($payload.PSObject.Properties.Match("conversationId").Count -gt 0) { [string]$payload.conversationId } else { "" }
    $sessionStatePath = Join-Path $gitRoot ".harness\session_verify_state.json"
    $sessionMutatedCode = $false
    if (Test-Path -LiteralPath $sessionStatePath) {
        try {
            $sessObj = Get-Content -LiteralPath $sessionStatePath -Raw | ConvertFrom-Json
            if ($sessObj -and (([string]::IsNullOrWhiteSpace($convId)) -or ($sessObj.conversationId -eq $convId))) {
                if ($sessObj.dirty_files) {
                    foreach ($sf in $sessObj.dirty_files) {
                        if (Test-IsCodeConfigSqlPath -RelPath ([string]$sf)) {
                            $sessionMutatedCode = $true
                            break
                        }
                    }
                }
            }
        } catch {
            # Ignore malformed session state
        }
    }

    # Read-only turn (no dirty code/config/sql files in git and no session code mutations): allow
    if ($dirtyCodeFiles.Count -eq 0 -and -not $sessionMutatedCode) {
        Write-StopDecision -Decision "allow"
    }

    # 4. Compute deterministic tree_digest and compare with .harness/last_verify_receipt.json
    $currentDigest = Compute-TreeDigest -GitRoot $gitRoot -DirtyCodeRelPaths $dirtyCodeFiles.ToArray()
    $receiptPath = Join-Path $gitRoot ".harness\last_verify_receipt.json"
    if (Test-Path -LiteralPath $receiptPath) {
        try {
            $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
            $verdict = [string]$receipt.overall_verdict
            $receiptDigest = [string]$receipt.tree_digest
            if (($receiptDigest -eq $currentDigest) -and ($verdict -eq "ACCEPTED" -or $verdict -eq "ACCEPTED_WITH_DEFERRED_FINDINGS")) {
                Write-StopDecision -Decision "allow"
            }
        } catch {
            # Fall through to block on corrupt receipt
        }
    }

    $wtLabel = "<WT>"
    $contractPath = Join-Path $gitRoot "task_contract.json"
    if (Test-Path -LiteralPath $contractPath) {
        try {
            $tc = Get-Content -LiteralPath $contractPath -Raw | ConvertFrom-Json
            if ($tc.task_id) { $wtLabel = [string]$tc.task_id }
        } catch {}
    }

    $shortDigest = if ($currentDigest.Length -gt 24) { $currentDigest.Substring(0, 24) } else { $currentDigest }
    $reason = "STOP_GATE_BLOCKED: Tree hien tai ($shortDigest) chua co bien lai verify ACCEPTED. Chay D:\harness-flow\harness-rust.cmd --audit-quality $wtLabel truoc khi bao hoan thanh."
    Write-StopDecision -Decision "continue" -Reason $reason
} catch {
    # Respect anti-loop guard if continuation cap already reached; otherwise fail-closed (`REQ-WT78A-08`)
    if ($contActive -and $execNum -ge 2) {
        Write-StopDecision -Decision "allow"
        return
    } else {
        $safeErr = Sanitize-StopError -RawMessage ([string]$_.Exception.Message)
        Write-StopDecision -Decision "continue" -Reason "STOP_GATE_INTERNAL_ERROR: Fail-closed stop gate exception ($safeErr). Run D:\harness-flow\harness-rust.cmd --audit-quality before completing."
        return
    }
}
