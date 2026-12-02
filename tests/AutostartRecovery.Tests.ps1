$ErrorActionPreference = 'Stop'

$sourcePath = Join-Path $PSScriptRoot '..\scripts\start-autostart.ps1'
$retentionHelperPath = Join-Path $PSScriptRoot '..\scripts\PersonalDCLogRetention.ps1'
. (Resolve-Path -LiteralPath $retentionHelperPath)
$script:CapturedPersonalDCEvents = @()
function Write-PersonalDCEvent {
    param([string]$Directory, [string]$Level, [string]$Event, [hashtable]$Data = @{})
    $script:CapturedPersonalDCEvents += [pscustomobject]@{
        Directory = $Directory
        Level = $Level
        Event = $Event
        Data = $Data
    }
}
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path -LiteralPath $sourcePath),
    [ref]$tokens,
    [ref]$parseErrors
)
if ($parseErrors.Count -gt 0) {
    throw "Supervisor source did not parse: $($parseErrors[0].Message)"
}

# Load helper functions for isolated probes and fixture logging. Never execute the supervisor's startup loop.
$helperNames = @('Write-Event', 'Redact-Message', 'Test-PortFree', 'Test-McpHealth', 'Test-McpHealthSustained', 'Test-TunnelReady')
foreach ($functionAst in $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in $helperNames
}, $true)) {
    Invoke-Expression $functionAst.Extent.Text
}

$script:BackendUrl = 'http://127.0.0.1:18765/mcp'
$script:TunnelHealthBase = 'http://127.0.0.1:18080'
$script:McpCalls = @()
$script:McpHealthOk = $true
$script:InitializeHasProtocol = $true
$script:TunnelResponses = @('live', 'ready')
$script:TunnelCalls = @()
$script:PortHasListener = $false
$script:CheckedPorts = @()

$script:PortGuardAst = $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.ForEachStatementAst] -and
        $node.Extent.Text -match 'Test-PortFree\s+\$port' -and
        $node.Extent.Text -match '18765' -and $node.Extent.Text -match '18080'
}, $true) | Select-Object -First 1

$script:HealthFailureIfAst = $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.IfStatementAst] -and
        $node.Extent.Text -match 'Personal DC MCP health check failed\.'
}, $true) | Select-Object -First 1
$script:HealthFailureIfText = if ($script:HealthFailureIfAst) { $script:HealthFailureIfAst.Extent.Text } else { '' }

$script:StopOwnedProcessAst = $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Stop-OwnedProcess'
}, $true) | Select-Object -First 1
$script:StopOwnedProcessText = if ($script:StopOwnedProcessAst) { $script:StopOwnedProcessAst.Extent.Text } else { '' }

$script:RuntimeFailureCatchAst = $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.CatchClauseAst] -and
        $node.Extent.Text -match 'supervised_runtime_failure'
}, $true) | Select-Object -First 1
$script:RuntimeFailureCatchBody = if ($script:RuntimeFailureCatchAst) {
    ($script:RuntimeFailureCatchAst.Body.Statements | ForEach-Object { $_.Extent.Text }) -join "`r`n"
} else { '' }

function Invoke-RestMethod {
    param($Method, $Uri, $Headers, $ContentType, $Body, $TimeoutSec)

    $request = $Body | ConvertFrom-Json
    $script:McpCalls += [pscustomobject]@{
        Uri = $Uri
        Method = $request.method
        ProtocolVersion = $Headers['MCP-Protocol-Version']
    }
    if ($request.method -eq 'initialize') {
        if ($script:InitializeHasProtocol) {
            return [pscustomobject]@{ result = [pscustomobject]@{ protocolVersion = '2025-03-26' } }
        }
        return [pscustomobject]@{ result = [pscustomobject]@{} }
    }
    if ($request.method -eq 'tools/call') {
        return [pscustomobject]@{
            result = [pscustomobject]@{ structuredContent = [pscustomobject]@{ ok = $script:McpHealthOk } }
        }
    }
    throw "Unexpected MCP method: $($request.method)"
}

function Invoke-WebRequest {
    param([switch]$UseBasicParsing, $Uri, $TimeoutSec)
    $script:TunnelCalls += $Uri
    $index = $script:TunnelCalls.Count - 1
    return [pscustomobject]@{ Content = $script:TunnelResponses[$index] }
}

function Get-NetTCPConnection {
    param($State, $LocalPort, $ErrorAction)
    $script:CheckedPorts += $LocalPort
    if ($script:PortHasListener) { return [pscustomobject]@{ LocalPort = $LocalPort } }
    return $null
}

Describe 'Personal DC autostart recovery probes' {
    BeforeEach {
        $script:McpCalls = @()
        $script:McpHealthOk = $true
        $script:InitializeHasProtocol = $true
        $script:TunnelResponses = @('live', 'ready')
        $script:TunnelCalls = @()
        $script:PortHasListener = $false
        $script:CheckedPorts = @()
        $script:LogDirectory = $null
        $script:CapturedPersonalDCEvents = @()
    }

    It 'requires MCP initialize and health tool success, including protocol negotiation' {
        (Test-McpHealth) | Should Be $true
        $script:McpCalls.Count | Should Be 2
        $script:McpCalls[0].Method | Should Be 'initialize'
        $script:McpCalls[1].Method | Should Be 'tools/call'
        $script:McpCalls[1].ProtocolVersion | Should Be '2025-03-26'

        $script:McpHealthOk = $false
        (Test-McpHealth) | Should Be $false

        $script:InitializeHasProtocol = $false
        (Test-McpHealth) | Should Be $false
    }

    It 'sustained health returns true on the first successful attempt without sleeping' {
        Mock Test-McpHealth { $true }
        Mock Start-Sleep { }
        (Test-McpHealthSustained) | Should Be $true
        Assert-MockCalled Test-McpHealth -Exactly 1 -Scope It
        Assert-MockCalled Start-Sleep -Exactly 0 -Scope It
    }

    It 'sustained health tolerates one failed probe and returns true on the second attempt' {
        $script:SustainedAttempts = 0
        Mock Test-McpHealth { $script:SustainedAttempts++; return ($script:SustainedAttempts -ge 2) }
        Mock Start-Sleep { }
        (Test-McpHealthSustained) | Should Be $true
        Assert-MockCalled Test-McpHealth -Exactly 2 -Scope It
        Assert-MockCalled Start-Sleep -Exactly 1 -Scope It
    }

    It 'sustained health returns false only after three failed probes with two sleeps between them' {
        Mock Test-McpHealth { $false }
        Mock Start-Sleep { }
        (Test-McpHealthSustained) | Should Be $false
        Assert-MockCalled Test-McpHealth -Exactly 3 -Scope It
        Assert-MockCalled Start-Sleep -Exactly 2 -Scope It
    }

    It 'supervisor loop uses the sustained health check at the health failure site' {
        $script:HealthFailureIfAst | Should Not Be $null
        $script:HealthFailureIfText | Should Match 'Test-McpHealthSustained'
        $script:HealthFailureIfText | Should Not Match 'Test-McpHealth(?!Sustained)'
    }

    It 'waits 15 seconds for an owned process to exit after stopping it' {
        $script:StopOwnedProcessAst | Should Not Be $null
        $script:StopOwnedProcessText | Should Match 'WaitForExit\(15000\)'
        $script:StopOwnedProcessText | Should Not Match 'WaitForExit\(5000\)'
    }

    It 'requires both tunnel liveness and readiness endpoints' {
        (Test-TunnelReady) | Should Be $true
        $script:TunnelCalls.Count | Should Be 2
        $script:TunnelCalls[0] | Should Be 'http://127.0.0.1:18080/healthz'
        $script:TunnelCalls[1] | Should Be 'http://127.0.0.1:18080/readyz'

        $script:TunnelResponses = @('live', 'not-ready')
        $script:TunnelCalls = @()
        (Test-TunnelReady) | Should Be $false
    }

    It 'refuses a port already owned by another listener' {
        (Test-PortFree 18765) | Should Be $true
        $script:PortHasListener = $true
        (Test-PortFree 18765) | Should Be $false
    }

    It 'aborts the production startup preflight on the first occupied loopback port' {
        $script:PortGuardAst | Should Not Be $null
        $script:PortHasListener = $true
        $failureMessage = $null
        try {
            Invoke-Expression $script:PortGuardAst.Extent.Text
        }
        catch {
            $failureMessage = $_.Exception.Message
        }

        $failureMessage | Should Match 'Required loopback port 18765 is already in use'
        $script:CheckedPorts.Count | Should Be 1
        $script:CheckedPorts[0] | Should Be 18765
    }

    It 'writes authentication failures through the production redaction path without logging secrets' {
        $script:RuntimeFailureCatchAst | Should Not Be $null
        $script:RuntimeFailureCatchBody | Should Match 'Redact-Message \$_.Exception.Message'
        $script:RuntimeFailureCatchBody | Should Match 'Write-Event "ERROR" "supervised_runtime_failure"'

        $testRoot = Join-Path ([IO.Path]::GetTempPath()) ("PersonalDC-AuthFailure-{0}" -f [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $testRoot | Out-Null
        $script:LogDirectory = $testRoot
        $previousKey = $env:CONTROL_PLANE_API_KEY
        $env:CONTROL_PLANE_API_KEY = 'fixture-auth-secret'
        $script:FailureCount = 0
        try {
            try {
                throw [System.Exception]::new('authentication failed fixture-auth-secret token=second-fixture-secret')
            }
            catch {
                Invoke-Expression $script:RuntimeFailureCatchBody
            }

            $script:CapturedPersonalDCEvents.Count | Should Be 1
            $script:CapturedPersonalDCEvents[0].Directory | Should Be $testRoot
            $script:CapturedPersonalDCEvents[0].Level | Should Be 'ERROR'
            $script:CapturedPersonalDCEvents[0].Event | Should Be 'supervised_runtime_failure'
            $script:CapturedPersonalDCEvents[0].Data.error | Should Match '\[REDACTED\]'
            $serializedData = ConvertTo-Json -InputObject $script:CapturedPersonalDCEvents[0].Data -Compress
            $serializedData | Should Not Match 'fixture-auth-secret'
            $serializedData | Should Not Match 'second-fixture-secret'
        }
        finally {
            $env:CONTROL_PLANE_API_KEY = $previousKey
            Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
            $script:LogDirectory = $null
        }
    }

    It 'redacts runtime credentials from messages and key-value fields' {
        $previousKey = $env:CONTROL_PLANE_API_KEY
        try {
            $env:CONTROL_PLANE_API_KEY = 'test-only-secret'
            $message = Redact-Message 'request failed test-only-secret token=other-secret'
            $message | Should Be 'request failed [REDACTED] token=[REDACTED]'
        }
        finally {
            $env:CONTROL_PLANE_API_KEY = $previousKey
        }
    }
}
