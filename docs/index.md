# ldap-for-ad docs

Auto-generated command reference.

## Cmdlets

- [Add-LdapAdcsAuthorityInformationAccess](./cmdlets/Add-LdapAdcsAuthorityInformationAccess.md) - Add-LdapAdcsAuthorityInformationAccess [[-Arguments] <Object[]>] [-WhatIf] [-Confirm] [<CommonParameters>]
- [Add-LdapAdcsCrlDistributionPoint](./cmdlets/Add-LdapAdcsCrlDistributionPoint.md) - Add-LdapAdcsCrlDistributionPoint [[-Arguments] <Object[]>] [-WhatIf] [-Confirm] [<CommonParameters>]
- [Add-LdapAdcsTemplate](./cmdlets/Add-LdapAdcsTemplate.md) - Add-LdapAdcsTemplate [[-Arguments] <Object[]>] [-WhatIf] [-Confirm] [<CommonParameters>]
- [Backup-LdapAdcsRoleService](./cmdlets/Backup-LdapAdcsRoleService.md) - Backup-LdapAdcsRoleService [[-Arguments] <Object[]>] [-WhatIf] [-Confirm] [<CommonParameters>]
- [Confirm-LdapAdcsAttestationIdentityKeyInfo](./cmdlets/Confirm-LdapAdcsAttestationIdentityKeyInfo.md) - Confirm-LdapAdcsAttestationIdentityKeyInfo [[-Arguments] <Object[]>] [<CommonParameters>]
- [Confirm-LdapAdcsEndorsementKeyInfo](./cmdlets/Confirm-LdapAdcsEndorsementKeyInfo.md) - Confirm-LdapAdcsEndorsementKeyInfo [[-Arguments] <Object[]>] [<CommonParameters>]
- [ConvertTo-LdapADAssetReportHtml](./cmdlets/ConvertTo-LdapADAssetReportHtml.md) - Renders a New-LdapADAssetReport result as a self-contained HTML page.
- [ConvertTo-LdapADTopologyReportHtml](./cmdlets/ConvertTo-LdapADTopologyReportHtml.md) - Renders a New-LdapADTopologyReport result as a self-contained HTML page.
- [Enable-LdapADAccount](./cmdlets/Enable-LdapADAccount.md) - Enable-LdapADAccount [-Account] <string> [[-UACOverride] <int>] [-Connection] <LdapConnection> [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
- [Get-AccountControlStatus](./cmdlets/Get-AccountControlStatus.md) - Get-AccountControlStatus [-UserAccountControl] <int> [<CommonParameters>]
- [Get-LdapAccount](./cmdlets/Get-LdapAccount.md) - Get-LdapAccount [[-Name] <string>] [[-Attributes] <string[]>] [[-Raw] <bool>] [[-UserAttribute] <string>] [[-ObjectClass] <string>] [[-BaseDN] <string>] [-Connection] <LdapConnection> [<CommonParameters>]
- [Get-LdapAccounts](./cmdlets/Get-LdapAccounts.md) - Get-LdapAccounts [[-Names] <string[]>] [[-Attributes] <string[]>] [[-Raw] <bool>] [[-UserAttribute] <string>] [[-ObjectClass] <string>] [[-BaseDN] <string>] [-Connection] <LdapConnection> [[-batchSize] <int>] [<CommonParameters>]
- [Get-LdapAdcsAuthorityInformationAccess](./cmdlets/Get-LdapAdcsAuthorityInformationAccess.md) - Get-LdapAdcsAuthorityInformationAccess [[-Arguments] <Object[]>] [<CommonParameters>]
- [Get-LdapAdcsCertificationAuthority](./cmdlets/Get-LdapAdcsCertificationAuthority.md) - Get-LdapAdcsCertificationAuthority [[-Arguments] <Object[]>] [<CommonParameters>]
- [Get-LdapAdcsCrlDistributionPoint](./cmdlets/Get-LdapAdcsCrlDistributionPoint.md) - Get-LdapAdcsCrlDistributionPoint [[-Arguments] <Object[]>] [<CommonParameters>]
- [Get-LdapAdcsTemplate](./cmdlets/Get-LdapAdcsTemplate.md) - Get-LdapAdcsTemplate [[-Arguments] <Object[]>] [<CommonParameters>]
- [Get-LdapGroup](./cmdlets/Get-LdapGroup.md) - Get-LdapGroup [[-Name] <string>] [[-Attributes] <string[]>] [[-Raw] <bool>] [[-GroupAttribute] <string>] [[-ObjectClass] <string>] [[-BaseDN] <string>] [-Connection] <LdapConnection> [<CommonParameters>]
- [Install-LdapForAdDependency](./cmdlets/Install-LdapForAdDependency.md) - Install-LdapForAdDependency [[-Version] <string>] [[-RuntimeIds] <string[]>] [-Force] [<CommonParameters>]
- [Invoke-LdapQuery](./cmdlets/Invoke-LdapQuery.md) - Invoke-LdapQuery [-Filter] <string> [[-BaseDN] <string>] [[-Attributes] <string[]>] [[-Scope] <string>] [-Connection] <LdapConnection> [[-Raw] <bool>] [[-PageSize] <int>] [<CommonParameters>]
- [New-LdapADAccount](./cmdlets/New-LdapADAccount.md) - New-LdapADAccount -Account <string> -ContainerDN <string> -Connection <LdapConnection> [-GivenName <string>] [-Surname <string>] [-DisplayName <string>] [-Description <string>] [-UserPrincipalName <string>] [-AdditionalAttributes <hashtable>] [-WhatIf] [-Confirm] [<CommonParameters>]
- [New-LdapADAssetReport](./cmdlets/New-LdapADAssetReport.md) - New-LdapADAssetReport [-Connection] <LdapConnection> [[-BaseDN] <string>] [[-PrivilegedGroups] <string[]>] [[-ExportAllUsersCsvPath] <string>] [[-ExportPrivilegedUsersCsvPath] <string>] [-IncludeUsers] [<CommonParameters>]
- [New-LdapADConnection](./cmdlets/New-LdapADConnection.md) - New-LdapADConnection [-Server] <string> [[-Port] <int>] [-Credential] <pscredential> [[-UseSsl] <bool>] [<CommonParameters>]
- [New-LdapADTopologyReport](./cmdlets/New-LdapADTopologyReport.md) - Builds a read-only Active Directory topology report over LDAP.
- [New-LdapConnection](./cmdlets/New-LdapConnection.md) - New-LdapConnection [-Server] <string> [[-Port] <int>] [[-UseSsl] <bool>] [[-Credential] <pscredential>] [<CommonParameters>]
- [New-LdapResource](./cmdlets/New-LdapResource.md) - New-LdapResource [-Container] <string> [-Attributes] <hashtable> [-Connection] <LdapConnection> [<CommonParameters>]
- [Publish-LdapAdcsCrl](./cmdlets/Publish-LdapAdcsCrl.md) - Publish-LdapAdcsCrl [[-Arguments] <Object[]>] [-WhatIf] [-Confirm] [<CommonParameters>]
- [Remove-LdapAdcsAuthorityInformationAccess](./cmdlets/Remove-LdapAdcsAuthorityInformationAccess.md) - Remove-LdapAdcsAuthorityInformationAccess [[-Arguments] <Object[]>] [-WhatIf] [-Confirm] [<CommonParameters>]
- [Remove-LdapAdcsCrlDistributionPoint](./cmdlets/Remove-LdapAdcsCrlDistributionPoint.md) - Remove-LdapAdcsCrlDistributionPoint [[-Arguments] <Object[]>] [-WhatIf] [-Confirm] [<CommonParameters>]
- [Remove-LdapAdcsTemplate](./cmdlets/Remove-LdapAdcsTemplate.md) - Remove-LdapAdcsTemplate [[-Arguments] <Object[]>] [-WhatIf] [-Confirm] [<CommonParameters>]
- [Restore-LdapAdcsRoleService](./cmdlets/Restore-LdapAdcsRoleService.md) - Restore-LdapAdcsRoleService [[-Arguments] <Object[]>] [-WhatIf] [-Confirm] [<CommonParameters>]
- [Test-LdapADObject](./cmdlets/Test-LdapADObject.md) - Test-LdapADObject [-Type] <string> [-Name] <string> [-Connection] <LdapConnection> [-BaseNameCheck] [<CommonParameters>]
- [Update-LdapADAccountPassword](./cmdlets/Update-LdapADAccountPassword.md) - Update-LdapADAccountPassword [-Account] <string> [[-Password] <securestring>] [[-GeneratedPasswordLength] <int>] [[-pwdAttribute] <string>] [-Connection] <LdapConnection> [-ReturnPassword] [-WhatIf] [-Confirm] [<CommonParameters>]
- [Update-LdapGroupMembers](./cmdlets/Update-LdapGroupMembers.md) - Update-LdapGroupMembers [-Group] <string> [-Account] <string> [-Connection] <LdapConnection> [-WhatIf] [-Confirm] [<CommonParameters>]
- [Update-LdapResource](./cmdlets/Update-LdapResource.md) - Update-LdapResource [-Container] <string> [-Attributes] <hashtable> [-Connection] <LdapConnection> [<CommonParameters>]
