<#
.SYNOPSIS
  Seeds the synthetic fixtures used by scenarios/collection-network-share-exfil.yaml on a lab share.

.DESCRIPTION
  Writes five small placeholder files (names fixed by the scenario) whose content is a [BAS-SIM-SHR]
  marker line. They are not real documents. Run it once, as the lab administrator, on the authorized
  lab share. Optionally creates a restricted directory with one placeholder file and, only when
  -DenyPrincipal is given, adds an explicit deny-read ACE for that principal so the permission
  boundary stage has something to enforce. Nothing else on the share is touched.

.EXAMPLE
  .\seed-share-fixtures.ps1 -SharePath \labhost\bas-lab -RestrictedPath \labhost\bas-restricted -DenyPrincipal 'CONTOSO\bas-test-user'
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$SharePath,
    [string]$RestrictedPath,
    [string]$DenyPrincipal
)
$ErrorActionPreference = 'Stop'
$fixtures = @('Finance_Q4_Report.xlsx', 'Employee_Records.csv', 'Customer_Export.csv', 'Policy_Overview.docx', 'Vendor_Contracts.pdf')

function Write-Fixture([string]$dir, [string]$name) {
    $p = Join-Path $dir $name
    if ($PSCmdlet.ShouldProcess($p, 'write synthetic fixture')) {
        Set-Content -LiteralPath $p -Value "[BAS-SIM-SHR] synthetic placeholder for $name. Not real data." -Encoding UTF8
    }
}

if (-not (Test-Path -LiteralPath $SharePath)) { throw "SharePath not found: $SharePath" }
foreach ($f in $fixtures) { Write-Fixture $SharePath $f }

if ($RestrictedPath) {
    if (-not (Test-Path -LiteralPath $RestrictedPath)) { throw "RestrictedPath not found: $RestrictedPath" }
    Write-Fixture $RestrictedPath 'Restricted_Notes.txt'
    if ($DenyPrincipal) {
        if ($PSCmdlet.ShouldProcess($RestrictedPath, "deny read to $DenyPrincipal")) {
            & icacls.exe $RestrictedPath /deny "${DenyPrincipal}:(OI)(CI)(R)" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls failed for $RestrictedPath" }
        }
    } else {
        Write-Warning 'No -DenyPrincipal given: the restricted directory is not restricted yet. The permission boundary stage will report FAIL until a deny or removal of read access is applied for the test user.'
    }
}
Write-Output "Seeded $($fixtures.Count) fixtures in $SharePath"
