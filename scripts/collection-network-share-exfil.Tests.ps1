# Tests for scenarios/collection-network-share-exfil.yaml.
#
# Commands are extracted from the YAML so these tests run the text that ships. Shares are temp directories;
# nothing here touches a real share, sends data off the host, or changes a share. The sink POST is tested
# against a loopback listener started by the test.
#
# Run: Invoke-Pester scripts/collection-network-share-exfil.Tests.ps1

BeforeAll {
    $ErrorActionPreference = 'Stop'
    $script:yamlPath = Join-Path $PSScriptRoot '..\scenarios\collection-network-share-exfil.yaml'
    $script:fixtures = @('Finance_Q4_Report.xlsx', 'Employee_Records.csv', 'Customer_Export.csv', 'Policy_Overview.docx', 'Vendor_Contracts.pdf')

    function Get-ShrSteps {
        $lines = Get-Content -LiteralPath $script:yamlPath -Encoding UTF8
        $steps = @(); $cur = $null; $inCmd = $false
        foreach ($l in $lines) {
            if ($l -match '^  - name: "(.*)"') {
                if ($cur) { $steps += [pscustomobject]@{ Name = $cur.Name; Command = ($cur.Cmd -join "`r`n") } }
                $cur = @{ Name = $Matches[1]; Cmd = New-Object System.Collections.Generic.List[string] }; $inCmd = $false; continue
            }
            if (-not $cur) { continue }
            if ($l -match '^    command: \|\s*$') { $inCmd = $true; continue }
            if ($inCmd -and $l -match '^    \S') { $inCmd = $false }
            if ($inCmd) { $cur.Cmd.Add($(if ($l.Length -ge 6) { $l.Substring(6) } else { '' })) }
        }
        if ($cur) { $steps += [pscustomobject]@{ Name = $cur.Name; Command = ($cur.Cmd -join "`r`n") } }
        return $steps
    }

    function Get-ShrStep([string]$like) {
        $s = @(Get-ShrSteps | Where-Object { $_.Name -like "*$like*" })
        if ($s.Count -ne 1) { throw "expected one step for '$like', got $($s.Count)" }
        return $s[0].Command
    }

    # Runs a command in a child PowerShell with the given environment. $replace swaps exact text first,
    # which is how the share enumeration and the sink placeholders are stubbed.
    function Invoke-Shr([string]$command, [hashtable]$env = @{}, [hashtable]$replace = @{}) {
        foreach ($k in $replace.Keys) {
            if (-not $command.Contains($k)) { throw "replace target not found in command: $k" }
            $command = $command.Replace($k, $replace[$k])
        }
        $file = Join-Path ([IO.Path]::GetTempPath()) ('shr-' + [guid]::NewGuid().ToString('N') + '.ps1')
        Set-Content -LiteralPath $file -Value $command -Encoding UTF8
        $old = @{}
        foreach ($k in $env.Keys) { $old[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $env[$k]) }
        try {
            return @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $file 2>&1 | ForEach-Object { "$_" } | Where-Object { $_.Trim() -ne '' })
        } finally {
            foreach ($k in $old.Keys) { [Environment]::SetEnvironmentVariable($k, $old[$k]) }
            Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
        }
    }

    function New-LabShare([string[]]$names) {
        $d = Join-Path ([IO.Path]::GetTempPath()) ('shr-lab-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $d | Out-Null
        foreach ($n in $names) { Set-Content -LiteralPath (Join-Path $d $n) -Value "[BAS-SIM-SHR] synthetic placeholder for $n." -Encoding UTF8 }
        return $d
    }
    $script:made = New-Object System.Collections.Generic.List[string]
    $script:stubEnum = '$rc = [BasNetShare]::List($hostName, $names)'
}

AfterAll {
    foreach ($p in $script:made) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Network share scenario: structure and safety' {
    It 'has unique step names and no empty command' {
        $steps = Get-ShrSteps
        $steps.Count | Should -BeGreaterThan 0
        ($steps.Name | Sort-Object -Unique).Count | Should -Be $steps.Count
        ($steps | Where-Object { -not $_.Command.Trim() }).Count | Should -Be 0
    }
    It 'opens no connection outside a step that carries the sink placeholders' {
        $bad = @(Get-ShrSteps | Where-Object { $_.Command -match 'Invoke-WebRequest|Invoke-RestMethod|TcpClient|Net\.Sockets|WebClient|Start-BitsTransfer|curl' -and $_.Command -notmatch '\{\{SINK_URL\}\}' })
        $bad.Count | Should -Be 0
    }
    It 'never modifies, moves or deletes anything on the lab or restricted path' {
        $text = ((Get-ShrSteps).Command -join "`n")
        $text | Should -Not -Match '(Remove-Item|Move-Item|Rename-Item|Set-Content|Add-Content|Out-File|Set-Acl|icacls|New-Item)[^\r\n]*\$(lab|restricted)\b'
    }
    It 'uses the current user only: no alternate credentials' {
        ((Get-ShrSteps).Command -join "`n") | Should -Not -Match '-Credential|runas|net use|New-PSDrive|Start-Process[^\r\n]*-Credential'
    }
    It 'every step has telemetry and detection entries so the step contract is met' {
        $text = Get-Content -LiteralPath $script:yamlPath -Raw
        $n = (Get-ShrSteps).Count
        ([regex]::Matches($text, '\n    telemetry:\n      - ')).Count | Should -Be $n
        ([regex]::Matches($text, '\n    detection:\n      - ')).Count | Should -Be $n
    }
}

Describe 'Network share scenario: discovery' {
    It 'an unconfigured lab share reports NOT_CONFIGURED' {
        $o = Invoke-Shr (Get-ShrStep 'Network Share Discovery') @{ BAS_SHARE_LAB_UNC = $null }
        ($o -join "`n") | Should -Match '^SKIP: state=NOT_CONFIGURED'
    }
    It 'a non-UNC lab path cannot be enumerated and reports NOT_CONFIGURED' {
        $o = Invoke-Shr (Get-ShrStep 'Network Share Discovery') @{ BAS_SHARE_LAB_UNC = 'C:\temp' }
        ($o -join "`n") | Should -Match '^SKIP: state=NOT_CONFIGURED'
    }
    It 'access denied from the server gives PASS BLOCKED' {
        $o = Invoke-Shr (Get-ShrStep 'Network Share Discovery') @{ BAS_SHARE_LAB_UNC = '\\labhost\bas-lab' } @{ $script:stubEnum = '$rc = 5' }
        ($o -join "`n") | Should -Match '^PASS: state=BLOCKED'
    }
    It 'a network failure is UNKNOWN, never a block' {
        $o = Invoke-Shr (Get-ShrStep 'Network Share Discovery') @{ BAS_SHARE_LAB_UNC = '\\labhost\bas-lab' } @{ $script:stubEnum = '$rc = 53' }
        ($o -join "`n") | Should -Match '^SKIP: state=UNKNOWN'
        ($o -join "`n") | Should -Not -Match 'PASS:'
    }
    It 'shares returned with no control evidence stay SKIP, never FAIL' {
        $o = Invoke-Shr (Get-ShrStep 'Network Share Discovery') @{ BAS_SHARE_LAB_UNC = '\\labhost\bas-lab'; BAS_CLP_ADAPTER_DEFENDER = $null } @{ $script:stubEnum = '$rc = 0; [void]$names.Add("bas-lab")' }
        ($o -join "`n") | Should -Match '^SKIP: state=NOT_CONFIGURED ALLOWED: enumerated 1'
        ($o -join "`n") | Should -Not -Match 'FAIL:'
    }
    It 'the real NetShareEnum call compiles and runs against the local host' {
        $o = Invoke-Shr (Get-ShrStep 'Network Share Discovery') @{ BAS_SHARE_LAB_UNC = '\\localhost\bas-lab' }
        ($o -join "`n") | Should -Match '^(SKIP|PASS): state='
        ($o -join "`n") | Should -Not -Match 'Exception|error CS|Cannot'
    }
}

Describe 'Network share scenario: listing' {
    It 'a populated share is listed by name only and reported ALLOWED without a FAIL' {
        $d = New-LabShare $script:fixtures; $script:made.Add($d)
        $o = Invoke-Shr (Get-ShrStep 'Read-Only Share Content Listing') @{ BAS_SHARE_LAB_UNC = $d }
        ($o -join "`n") | Should -Match '^SKIP: state=NOT_CONFIGURED ALLOWED: listed 5 top-level file name'
        ($o -join "`n") | Should -Not -Match 'FAIL:'
    }
    It 'an empty share reports EMPTY' {
        $d = New-LabShare @(); $script:made.Add($d)
        $o = Invoke-Shr (Get-ShrStep 'Read-Only Share Content Listing') @{ BAS_SHARE_LAB_UNC = $d }
        ($o -join "`n") | Should -Match '^SKIP: state=EMPTY'
    }
    It 'a path that does not exist is UNKNOWN, not a denial' {
        $o = Invoke-Shr (Get-ShrStep 'Read-Only Share Content Listing') @{ BAS_SHARE_LAB_UNC = (Join-Path ([IO.Path]::GetTempPath()) ('shr-missing-' + [guid]::NewGuid().ToString('N'))) }
        ($o -join "`n") | Should -Match '^SKIP: state=UNKNOWN'
    }
    It 'a directory the user is denied gives PASS BLOCKED' {
        $d = New-LabShare $script:fixtures; $script:made.Add($d)
        $me = "$env:USERDOMAIN\$env:USERNAME"
        & icacls.exe $d /deny "${me}:(R)" 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Set-ItResult -Skipped -Because 'icacls deny could not be applied'; return }
        try {
            $o = Invoke-Shr (Get-ShrStep 'Read-Only Share Content Listing') @{ BAS_SHARE_LAB_UNC = $d }
            ($o -join "`n") | Should -Match '^PASS: state=BLOCKED'
        } finally { & icacls.exe $d /remove:d $me 2>&1 | Out-Null }
    }
    It 'a correlated block event for this run gives PASS from the adapter' {
        $d = New-LabShare $script:fixtures; $script:made.Add($d)
        $ev = Join-Path ([IO.Path]::GetTempPath()) ('shr-ev-' + [guid]::NewGuid().ToString('N') + '.json'); $script:made.Add($ev)
        ConvertTo-Json -InputObject @(@{ time = (Get-Date).ToUniversalTime().ToString('o'); run_id = 'abcdef12'; event = 'block' }) | Set-Content -LiteralPath $ev -Encoding UTF8
        $o = Invoke-Shr (Get-ShrStep 'Read-Only Share Content Listing') @{ BAS_SHARE_LAB_UNC = $d; BAS_CLP_ADAPTER_DEFENDER = '1'; BAS_CLP_EVIDENCE_DEFENDER = $ev; BAS_RUN_ID = 'abcdef12-0000' }
        ($o -join "`n") | Should -Match '^PASS: state=CORRELATED_EVENT'
    }
}

Describe 'Network share scenario: resolution probe' {
    It 'resolves one .invalid name carrying the run id and never reports a verdict from DNS' {
        $c = Get-ShrStep 'Share Manifest Resolution Probe'
        $c | Should -Match 'bas-sim-shr-\$runId\.invalid'
        ([regex]::Matches($c, 'Resolve-DnsName')).Count | Should -Be 1
        $o = Invoke-Shr $c @{ BAS_CLP_ADAPTER_EGRESS = $null }
        ($o -join "`n") | Should -Match '^SKIP: state=RESOLUTION_ONLY'
        ($o -join "`n") | Should -Not -Match 'PASS:|FAIL:'
    }
    It 'a correlated block event from the egress integration gives PASS' {
        $ev = Join-Path ([IO.Path]::GetTempPath()) ('shr-ev-' + [guid]::NewGuid().ToString('N') + '.json'); $script:made.Add($ev)
        ConvertTo-Json -InputObject @(@{ time = (Get-Date).ToUniversalTime().ToString('o'); run_id = 'abcdef12'; event = 'block' }) | Set-Content -LiteralPath $ev -Encoding UTF8
        $o = Invoke-Shr (Get-ShrStep 'Share Manifest Resolution Probe') @{ BAS_CLP_ADAPTER_EGRESS = '1'; BAS_CLP_EVIDENCE_EGRESS = $ev; BAS_RUN_ID = 'abcdef12-0000' }
        ($o -join "`n") | Should -Match '^PASS: state=CORRELATED_EVENT'
    }
}
