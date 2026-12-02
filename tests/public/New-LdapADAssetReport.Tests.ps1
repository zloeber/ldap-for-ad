BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../ldap-for-ad.psd1') -Force
}

Describe 'New-LdapADAssetReport' {
    BeforeAll {
        InModuleScope 'ldap-for-ad' {
            $ft = { param($daysAgo) ([datetime]::UtcNow.AddDays(-$daysAgo)).ToFileTimeUtc().ToString() }
            function script:New-FakeUser($sam, $uac, $pwdLastSet, $logon, $lockout) {
                [pscustomobject]@{
                    dn                 = "CN=$sam,OU=Users,DC=example,DC=com"
                    distinguishedName  = "CN=$sam,OU=Users,DC=example,DC=com"
                    cn                 = $sam
                    displayName        = "User $sam"
                    name               = $sam
                    sAMAccountName     = $sam
                    userPrincipalName  = "$sam@example.com"
                    userAccountControl = [string]$uac
                    pwdLastSet         = $pwdLastSet
                    lastLogonTimestamp = $logon
                    lockoutTime        = $lockout
                }
            }
            $script:FakeUsers = @(
                (New-FakeUser 'alice' 512 (& $ft 10) (& $ft 1) '0')
                (New-FakeUser 'bob' (512 + 2) (& $ft 10) (& $ft 1) '0')
                (New-FakeUser 'carol' (512 + 32 + 65536) (& $ft 400) $null '0')
                (New-FakeUser 'dave' (512 + 524288) (& $ft 10) (& $ft 200) '0')
                (New-FakeUser 'erin' (512 + 4194304) '0' (& $ft 1) '0')
                (New-FakeUser 'frank' 512 (& $ft 10) (& $ft 1) (& $ft 3))
            )
            $script:FakeGroups = @(
                [pscustomobject]@{ dn = 'CN=Domain Admins,CN=Users,DC=example,DC=com'; cn = 'Domain Admins'; sAMAccountName = 'Domain Admins'; groupType = '-2147483646'; member = @('CN=alice,OU=Users,DC=example,DC=com', 'CN=Nested Admins,OU=Groups,DC=example,DC=com') }
                [pscustomobject]@{ dn = 'CN=Administrators,CN=Builtin,DC=example,DC=com'; cn = 'Administrators'; sAMAccountName = 'Administrators'; groupType = '-2147483643'; member = $null }
                [pscustomobject]@{ dn = 'CN=Nested Admins,OU=Groups,DC=example,DC=com'; cn = 'Nested Admins'; sAMAccountName = 'Nested Admins'; groupType = '2'; member = $null }
                [pscustomobject]@{ dn = 'CN=Dist List,OU=Groups,DC=example,DC=com'; cn = 'Dist List'; sAMAccountName = 'Dist List'; groupType = '8'; member = $null }
            )
        }
    }

    BeforeEach {
        InModuleScope 'ldap-for-ad' {
            Mock Resolve-LdapDirectoryContext { [pscustomobject]@{ BaseDN = 'DC=example,DC=com' } }
            Mock Invoke-LdapQuery {
                if ($Filter -like '*objectCategory=person*') { return $script:FakeUsers }
                if ($Filter -eq '(objectClass=group)') { return $script:FakeGroups }
                if ($Filter -like '*distinguishedName=*') {
                    return @($script:FakeUsers | Where-Object { $Filter -like "*distinguishedName=$($_.dn))*" })
                }
                @()
            }
            $script:Conn = [Novell.Directory.Ldap.LdapConnection]::new()
        }
    }

    It 'counts user statistics from userAccountControl flags' {
        InModuleScope 'ldap-for-ad' {
            $r = New-LdapADAssetReport -Connection $script:Conn
            $r.BaseDN | Should -Be 'DC=example,DC=com'
            $r.UserStatistics.TotalUsers | Should -Be 6
            $r.UserStatistics.Disabled | Should -Be 1
            $r.UserStatistics.Enabled | Should -Be 5
            $r.UserStatistics.PasswordNotRequired | Should -Be 1
            $r.UserStatistics.PasswordDoesNotExpire | Should -Be 1
            $r.UserStatistics.UnconstrainedDelegation | Should -Be 1
            $r.UserStatistics.NoPreAuthRequired | Should -Be 1
            $r.UserStatistics.PasswordMustChange | Should -Be 1
            $r.UserStatistics.Locked | Should -Be 1
        }
    }

    It 'counts groups by type and recognises BuiltIn groups' {
        InModuleScope 'ldap-for-ad' {
            $r = New-LdapADAssetReport -Connection $script:Conn
            $r.GroupStatistics.TotalGroups | Should -Be 4
            $r.GroupStatistics.BuiltIn | Should -Be 1
            $r.GroupStatistics.GlobalSecurity | Should -Be 1
            $r.GroupStatistics.DomainLocalSecurity | Should -Be 1
            $r.GroupStatistics.GlobalDistribution | Should -Be 1
            $r.GroupStatistics.UniversalDistribution | Should -Be 1
        }
    }

    It 'resolves privileged members to users and leaves nested groups unresolved' {
        InModuleScope 'ldap-for-ad' {
            $r = New-LdapADAssetReport -Connection $script:Conn -PrivilegedGroups 'Domain Admins', 'Enterprise Admins'
            $da = $r.PrivilegedGroupStatistics | Where-Object GroupName -EQ 'Domain Admins'
            $da.Found | Should -BeTrue
            $da.MemberCount | Should -Be 2
            ($r.PrivilegedGroupStatistics | Where-Object GroupName -EQ 'Enterprise Admins').Found | Should -BeFalse
            @($r.PrivilegedGroupMembers).Count | Should -Be 1
            $r.PrivilegedGroupMembers[0].LogonId | Should -Be 'alice'
            $r.PrivilegedGroupMembers[0].GroupName | Should -Be 'Domain Admins'
        }
    }

    It 'omits Users by default and adds normalized users with -IncludeUsers' {
        InModuleScope 'ldap-for-ad' {
            (New-LdapADAssetReport -Connection $script:Conn).PSObject.Properties.Name | Should -Not -Contain 'Users'
            $r = New-LdapADAssetReport -Connection $script:Conn -IncludeUsers
            @($r.Users).Count | Should -Be 6
            ($r.Users | Where-Object SamAccountName -EQ 'carol').PasswordNotRequired | Should -BeTrue
            ($r.Users | Where-Object SamAccountName -EQ 'bob').Enabled | Should -BeFalse
            ($r.Users | Where-Object SamAccountName -EQ 'carol').LastLogonTimestamp | Should -BeNullOrEmpty
        }
    }

    It 'throws when no BaseDN can be determined' {
        InModuleScope 'ldap-for-ad' {
            Mock Resolve-LdapDirectoryContext { [pscustomobject]@{ BaseDN = $null } }
            { New-LdapADAssetReport -Connection $script:Conn } | Should -Throw '*BaseDN*'
        }
    }
}
