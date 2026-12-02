Describe 'ldap-for-ad module' {
    It 'imports and exposes core LDAP commands' {
        Import-Module "$PSScriptRoot/../../ldap-for-ad.psd1" -Force

        $commands = @(
            'Install-LdapForAdDependency',
            'New-LdapConnection',
            'New-LdapADConnection',
            'New-LdapADAssetReport',
            'Invoke-LdapQuery',
            'Get-LdapAccount',
            'Get-LdapAccounts',
            'Get-LdapGroup',
            'Get-LdapAdcsCertificationAuthority',
            'Get-LdapAdcsTemplate',
            'Backup-LdapAdcsRoleService',
            'Restore-LdapAdcsRoleService',
            'Confirm-LdapAdcsAttestationIdentityKeyInfo',
            'Confirm-LdapAdcsEndorsementKeyInfo'
        )

        foreach ($command in $commands) {
            Get-Command $command -ErrorAction Stop | Should -Not -BeNullOrEmpty
        }
    }
}
