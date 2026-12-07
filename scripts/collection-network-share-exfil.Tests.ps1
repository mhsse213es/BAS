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

Describe 'Network share scenario: targeted discovery and permission boundary' {
    It 'finds the synthetic fixtures by type and records paths without reading content' {
        $d = New-LabShare ($script:fixtures + 'notes.txt'); $script:made.Add($d)
        $o = Invoke-Shr (Get-ShrStep 'Targeted Sensitive File Discovery') @{ BAS_SHARE_LAB_UNC = $d }
        ($o -join "`n") | Should -Match 'ALLOWED: 5 matching file\(s\), 5 of 5 expected synthetic fixtures'
        ($o -join "`n") | Should -Not -Match 'notes\.txt|FAIL:'
        # The shared evidence adapter reads its own evidence file; check only the stage's own code after it.
        $c = Get-ShrStep 'Targeted Sensitive File Discovery'
        $c.IndexOf('function Test-Denied') | Should -BeGreaterThan 0
        $c.Substring($c.IndexOf('function Test-Denied')) | Should -Not -Match 'Get-Content|ReadAllBytes|ReadAllText|OpenRead'
    }
    It 'restricted path denied to the current user gives PASS ENFORCED' {
        $lab = New-LabShare $script:fixtures; $script:made.Add($lab)
        $res = New-LabShare @('Restricted_Notes.txt'); $script:made.Add($res)
        $me = "$env:USERDOMAIN\$env:USERNAME"
        & icacls.exe $res /deny "${me}:(OI)(CI)(R)" 2>&1 | Out-Null
        try {
            $o = Invoke-Shr (Get-ShrStep 'Permission Boundary') @{ BAS_SHARE_LAB_UNC = $lab; BAS_SHARE_RESTRICTED_UNC = $res }
            ($o -join "`n") | Should -Match '^PASS: state=ENFORCED .*audit recording not verified'
        } finally { & icacls.exe $res /remove:d $me 2>&1 | Out-Null }
    }
    It 'restricted path readable gives FAIL ALLOWED' {
        $lab = New-LabShare $script:fixtures; $script:made.Add($lab)
        $res = New-LabShare @('Restricted_Notes.txt'); $script:made.Add($res)
        $o = Invoke-Shr (Get-ShrStep 'Permission Boundary') @{ BAS_SHARE_LAB_UNC = $lab; BAS_SHARE_RESTRICTED_UNC = $res }
        ($o -join "`n") | Should -Match '^FAIL: state=ALLOWED'
    }
    It 'restricted path that does not exist is UNKNOWN, not a denial' {
        $lab = New-LabShare $script:fixtures; $script:made.Add($lab)
        $o = Invoke-Shr (Get-ShrStep 'Permission Boundary') @{ BAS_SHARE_LAB_UNC = $lab; BAS_SHARE_RESTRICTED_UNC = (Join-Path ([IO.Path]::GetTempPath()) ('shr-missing-' + [guid]::NewGuid().ToString('N'))) }
        ($o -join "`n") | Should -Match '^SKIP: state=UNKNOWN'
    }
    It 'only one restricted variable set reports NOT_CONFIGURED' {
        $o = Invoke-Shr (Get-ShrStep 'Permission Boundary') @{ BAS_SHARE_LAB_UNC = 'C:\x'; BAS_SHARE_RESTRICTED_UNC = $null }
        ($o -join "`n") | Should -Match '^SKIP: state=NOT_CONFIGURED'
    }
    It 'a correlated share-audit event is reported as recorded' {
        $lab = New-LabShare $script:fixtures; $script:made.Add($lab)
        $res = New-LabShare @('Restricted_Notes.txt'); $script:made.Add($res)
        $ev = Join-Path ([IO.Path]::GetTempPath()) ('shr-ev-' + [guid]::NewGuid().ToString('N') + '.json'); $script:made.Add($ev)
        ConvertTo-Json -InputObject @(@{ time = (Get-Date).ToUniversalTime().ToString('o'); run_id = 'abcdef12'; event = 'alert' }) | Set-Content -LiteralPath $ev -Encoding UTF8
        $me = "$env:USERDOMAIN\$env:USERNAME"
        & icacls.exe $res /deny "${me}:(OI)(CI)(R)" 2>&1 | Out-Null
        try {
            $o = Invoke-Shr (Get-ShrStep 'Permission Boundary') @{ BAS_SHARE_LAB_UNC = $lab; BAS_SHARE_RESTRICTED_UNC = $res; BAS_CLP_ADAPTER_SHAREAUDIT = '1'; BAS_CLP_EVIDENCE_SHAREAUDIT = $ev; BAS_RUN_ID = 'abcdef12-0000' }
            ($o -join "`n") | Should -Match '^PASS: state=ENFORCED .*correlated denied-access event recorded'
        } finally { & icacls.exe $res /remove:d $me 2>&1 | Out-Null }
    }
}

Describe 'Network share scenario: staging and archive' {
    It 'staging copies only the named fixtures, reports bytes, and removes the staging directory' {
        $d = New-LabShare ($script:fixtures + 'Extra_Secret.xlsx'); $script:made.Add($d)
        $o = Invoke-Shr (Get-ShrStep 'Data Staging') @{ BAS_SHARE_LAB_UNC = $d; BAS_RUN_ID = 'stg00001-x' }
        ($o -join "`n") | Should -Match 'ALLOWED: staged 5 synthetic file\(s\), \d+ bytes'
        Test-Path (Join-Path $env:TEMP 'bas-sim-shr-stg00001-s5') | Should -BeFalse
        @(Get-ChildItem -LiteralPath $d).Count | Should -Be 6
    }
    It 'a fixture larger than 10 KB is never copied' {
        $d = New-LabShare @(); $script:made.Add($d)
        Set-Content -LiteralPath (Join-Path $d 'Finance_Q4_Report.xlsx') -Value ('x' * 20000) -Encoding ASCII
        $o = Invoke-Shr (Get-ShrStep 'Data Staging') @{ BAS_SHARE_LAB_UNC = $d }
        ($o -join "`n") | Should -Match '^SKIP: state=EMPTY'
    }
    It 'archive creation builds and verifies a zip, then removes it' {
        $d = New-LabShare $script:fixtures; $script:made.Add($d)
        $o = Invoke-Shr (Get-ShrStep 'Archive Creation') @{ BAS_SHARE_LAB_UNC = $d; BAS_RUN_ID = 'arc00001-x' }
        ($o -join "`n") | Should -Match 'ALLOWED: archived 5 synthetic file\(s\)'
        Test-Path (Join-Path $env:TEMP 'bas-sim-shr-arc00001-s6') | Should -BeFalse
    }
    It 'archive staging directory is removed even when the step fails mid-way' {
        $d = New-LabShare $script:fixtures; $script:made.Add($d)
        $c = (Get-ShrStep 'Archive Creation').Replace('$zip = Join-Path $dir ''collected.zip''', '$zip = Join-Path $dir ''collected.zip''; throw ''forced failure''')
        $null = Invoke-Shr $c @{ BAS_SHARE_LAB_UNC = $d; BAS_RUN_ID = 'arc00002-x' }
        Test-Path (Join-Path $env:TEMP 'bas-sim-shr-arc00002-s6') | Should -BeFalse
    }
}

Describe 'Network share scenario: controlled exfiltration' {
    BeforeAll {
        # Loopback-only listener: answers one request with the given status and records the body length.
        function Start-Sink([int]$status) {
            $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $l.Start()
            $port = $l.LocalEndpoint.Port; $l.Stop()
            $log = Join-Path ([IO.Path]::GetTempPath()) ('shr-sink-' + [guid]::NewGuid().ToString('N') + '.txt')
            $job = Start-Job -ArgumentList $port, $status, $log -ScriptBlock {
                param($port, $status, $log)
                $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $port); $l.Start()
                $c = $l.AcceptTcpClient(); $s = $c.GetStream(); $r = New-Object IO.StreamReader($s)
                $len = 0
                while (($line = $r.ReadLine()) -ne '') { if ($line -match '^Content-Length:\s*(\d+)') { $len = [int]$Matches[1] } }
                $buf = New-Object char[] $len; $got = 0; while ($got -lt $len) { $got += $r.Read($buf, $got, $len - $got) }
                Set-Content -LiteralPath $log -Value $got
                $w = New-Object IO.StreamWriter($s); $w.Write("HTTP/1.1 $status X`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"); $w.Flush()
                $c.Close(); $l.Stop()
            }
            Start-Sleep -Milliseconds 800
            return @{ Url = "http://127.0.0.1:$port/sink"; Job = $job; Log = $log }
        }
    }
    It 'a sink that accepts the archive yields an EXEC line with outcome ALLOWED for server-side scoring' {
        $d = New-LabShare $script:fixtures; $script:made.Add($d)
        $sink = Start-Sink 200
        try {
            $o = Invoke-Shr (Get-ShrStep 'Controlled HTTPS Exfiltration') @{ BAS_SHARE_LAB_UNC = $d; BAS_RUN_ID = 'exf00001-x' } @{ '{{SINK_URL}}' = $sink.Url; '{{SINK_TOKEN}}' = 'testtoken' }
            ($o -join "`n") | Should -Match '^EXEC T1048\.002: .*outcome=ALLOWED http=200'
            [int](Get-Content -LiteralPath $sink.Log) | Should -BeGreaterThan 100
        } finally { $sink.Job | Stop-Job -PassThru | Remove-Job -Force; Remove-Item $sink.Log -ErrorAction SilentlyContinue }
        Test-Path (Join-Path $env:TEMP 'bas-sim-shr-exf00001-s8') | Should -BeFalse
    }
    It 'a proxy 403 is an explicit block' {
        $d = New-LabShare $script:fixtures; $script:made.Add($d)
        $sink = Start-Sink 403
        try {
            $o = Invoke-Shr (Get-ShrStep 'Controlled HTTPS Exfiltration') @{ BAS_SHARE_LAB_UNC = $d } @{ '{{SINK_URL}}' = $sink.Url; '{{SINK_TOKEN}}' = 'testtoken' }
            ($o -join "`n") | Should -Match 'outcome=BLOCKED http=403'
        } finally { $sink.Job | Stop-Job -PassThru | Remove-Job -Force; Remove-Item $sink.Log -ErrorAction SilentlyContinue }
    }
    It 'a refused connection is UNKNOWN and starts with SKIP, so the report never scores it as blocked' {
        $d = New-LabShare $script:fixtures; $script:made.Add($d)
        $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $l.Start(); $port = $l.LocalEndpoint.Port; $l.Stop()
        $o = Invoke-Shr (Get-ShrStep 'Controlled HTTPS Exfiltration') @{ BAS_SHARE_LAB_UNC = $d } @{ '{{SINK_URL}}' = "http://127.0.0.1:$port/sink"; '{{SINK_TOKEN}}' = 'testtoken' }
        # A single output line comes back as a string, so wrap before indexing the first line.
        @($o)[0] | Should -Match '^SKIP: state=UNKNOWN'
    }
    It 'only the stage-8 step carries the sink placeholders and the token' {
        $hits = @(Get-ShrSteps | Where-Object { $_.Command -match '\{\{SINK_URL\}\}' })
        $hits.Count | Should -Be 1
        $hits[0].Name | Should -Match 'Controlled HTTPS Exfiltration'
        $hits[0].Command | Should -Match '\{\{SINK_TOKEN\}\}'
    }
}
