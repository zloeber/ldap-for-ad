BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../ldap-for-ad.psd1') -Force
}

Describe 'ConvertFrom-LdapEntry' {
    BeforeEach {
        InModuleScope 'ldap-for-ad' {
            $set = [Novell.Directory.Ldap.LdapAttributeSet]::new()
            $null = $set.Add([Novell.Directory.Ldap.LdapAttribute]::new('sAMAccountName', 'jdoe'))
            $null = $set.Add([Novell.Directory.Ldap.LdapAttribute]::new('memberOf', [string[]]@('CN=A,DC=example,DC=com', 'CN=B,DC=example,DC=com')))
            $script:Entry = [Novell.Directory.Ldap.LdapEntry]::new('CN=Jane Doe,OU=Users,DC=example,DC=com', $set)
        }
    }

    It 'returns dn, single-valued as string, multi-valued as array' {
        InModuleScope 'ldap-for-ad' {
            $o = ConvertFrom-LdapEntry -Entry $script:Entry -Attributes @('sAMAccountName', 'memberOf')
            $o.dn | Should -Be 'CN=Jane Doe,OU=Users,DC=example,DC=com'
            $o.sAMAccountName | Should -BeOfType [string]
            $o.sAMAccountName | Should -Be 'jdoe'
            @($o.memberOf).Count | Should -Be 2
            $o.memberOf[1] | Should -Be 'CN=B,DC=example,DC=com'
        }
    }

    It 'returns $null for a missing attribute but keeps the property' {
        InModuleScope 'ldap-for-ad' {
            $o = ConvertFrom-LdapEntry -Entry $script:Entry -Attributes @('sAMAccountName', 'mail')
            $o.PSObject.Properties.Name | Should -Contain 'mail'
            $o.mail | Should -BeNullOrEmpty
            $o.sAMAccountName | Should -Be 'jdoe'
        }
    }

    It 'matches attribute names case-insensitively' {
        InModuleScope 'ldap-for-ad' {
            (ConvertFrom-LdapEntry -Entry $script:Entry -Attributes @('samaccountname')).sAMAccountName | Should -Be 'jdoe'
        }
    }

    It 'uses every attribute on the entry when none are requested' {
        InModuleScope 'ldap-for-ad' {
            $o = ConvertFrom-LdapEntry -Entry $script:Entry
            $o.PSObject.Properties.Name | Should -Contain 'sAMAccountName'
            $o.PSObject.Properties.Name | Should -Contain 'memberOf'
        }
    }
}
