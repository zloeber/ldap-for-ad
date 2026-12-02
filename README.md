# ldap-for-ad

Lightweight PowerShell module for LDAP-focused Active Directory operations plus ADCS wrapper commands.

## Documentation (local pages site)

- Generated docs index: [docs/index.md](./docs/index.md)
- Cmdlet pages: [docs/cmdlets/](./docs/cmdlets/)

To regenerate docs:

```powershell
task docs
```

## Install locally as a PowerShell module

From this repository root:

```powershell
$moduleName = 'ldap-for-ad'
$target = Join-Path $HOME ".local/share/powershell/Modules/$moduleName"
New-Item -ItemType Directory -Path $target -Force | Out-Null
Copy-Item -Path ./* -Destination $target -Recurse -Force
Import-Module "$target/ldap-for-ad.psd1" -Force
Get-Command -Module ldap-for-ad
```

On Windows, use the standard user module path:

```powershell
$target = Join-Path $HOME "Documents/PowerShell/Modules/ldap-for-ad"
```

## Update/install Novell LDAP DLL for current architecture

The repo now bakes runtime-specific assemblies under [lib/](./lib/), and module import selects the best match for the running runtime (`win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `osx-x64`, `osx-arm64`) with fallback to the generic DLL.

To refresh baked assemblies to the latest package:

```powershell
Import-Module ./ldap-for-ad.psd1 -Force
Install-LdapForAdDependency -Version latest -Force
```

To refresh only selected runtime folders:

```powershell
Install-LdapForAdDependency -RuntimeIds @('linux-x64','win-x64') -Force
```

## Generate an HTML asset report

```powershell
Import-Module ./ldap-for-ad.psd1 -Force

$credential = Get-Credential   # e.g. CN=svc-ldap-read,OU=Service Accounts,DC=example,DC=com
$connection = New-LdapADConnection -Server 'dc01.example.com' -Port 636 -Credential $credential

# -IncludeUsers adds a Users property so the HTML can list per-account risks.
$report = New-LdapADAssetReport -Connection $connection -BaseDN 'DC=example,DC=com' -IncludeUsers
$connection.Disconnect()

ConvertTo-LdapADAssetReportHtml -Report $report -Path ./ad-report.html -StaleDays 90 -OldPasswordDays 365 | Out-Null
```

The page is self-contained (inline CSS/JS) and every value is HTML-encoded. Without `-IncludeUsers` the per-account risk lists are omitted.

## Generate a topology report

```powershell
$topology = New-LdapADTopologyReport -Connection $connection -IncludeDnsRecords
ConvertTo-LdapADTopologyReportHtml -Report $topology -Path ./ad-topology.html | Out-Null
$topology | ConvertTo-Json -Depth 8 | Set-Content ./ad-topology.json   # re-render later from JSON
```

The topology report covers:

- FSMO roles, each mapped to its owning domain controller and site; owners that point at a deleted DSA are flagged as orphaned.
- A sites-and-services diagram with an expandable section per site (subnets, domain controllers, links).
- Site links, the inter-site replication matrix and every replication connection.
- Trusts, plus forest and domain functional levels.
- AD-integrated DNS zones from all three partitions, decoded from `dnsRecord`/`dnsProperty`, including policy zone scopes and replication-conflict copies.
- Server operating-system lifecycle and delegation/LAPS hygiene.

It reads with ordinary authenticated-user rights.

The module uses the async-only Novell.Directory.Ldap.NETStandard 4.x API; run `Invoke-Pester -Path ./tests` to check the API contract without an LDAP server.
