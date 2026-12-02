# ldap-for-ad

Lightweight PowerShell module focused on LDAP operations for Active Directory, plus wrappers for common ADCSAdministration commands.

## Core LDAP commands

- `New-LdapConnection`
- `New-LdapADConnection`
- `Invoke-LdapQuery`
- `Get-LdapAccount`
- `Get-LdapAccounts`
- `Get-LdapGroup`
- `Test-LdapADObject`
- `New-LdapADAccount`
- `Enable-LdapADAccount`
- `Update-LdapADAccountPassword`
- `Update-LdapGroupMembers`
- `New-LdapResource`
- `Update-LdapResource`

## ADCS wrapper commands

- `Get-LdapAdcsCertificationAuthority`
- `Get-LdapAdcsTemplate`
- `Add-LdapAdcsTemplate`
- `Remove-LdapAdcsTemplate`
- `Get-LdapAdcsAuthorityInformationAccess`
- `Add-LdapAdcsAuthorityInformationAccess`
- `Remove-LdapAdcsAuthorityInformationAccess`
- `Get-LdapAdcsCrlDistributionPoint`
- `Add-LdapAdcsCrlDistributionPoint`
- `Remove-LdapAdcsCrlDistributionPoint`
- `Publish-LdapAdcsCrl`

Wrappers pass arguments through to the corresponding `ADCSAdministration` cmdlets.

## Tooling

- `.mise.toml` provides `powershell` and `task`.
- `Taskfile.yml` provides:
  - `task tools`
  - `task import`
  - `task test`
