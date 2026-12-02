BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../ldap-for-ad.psd1') -Force

    function New-TestUser($sam, [hashtable]$Override = @{}) {
        $u = [ordered]@{
            DistinguishedName = "CN=$sam,OU=Users,DC=example,DC=com"; SamAccountName = $sam; DisplayName = "User $sam"
            Enabled = $true; Disabled = $false; Locked = $false; PasswordDoesNotExpire = $false; PasswordMustChange = $false
            PasswordNotRequired = $false; UnconstrainedDelegation = $false; NotTrustedForDelegation = $false
            NoPreAuthRequired = $false; PasswordReversible = $false
            PasswordLastSet = (Get-Date).AddDays(-10); PasswordAgeDays = 10; LastLogonTimestamp = (Get-Date).AddDays(-1)
        }
        foreach ($k in $Override.Keys) { $u[$k] = $Override[$k] }
        [pscustomobject]$u
    }

    $script:Users = @(
        New-TestUser 'alice'
        New-TestUser 'carol' @{ PasswordNotRequired = $true; PasswordDoesNotExpire = $true; PasswordAgeDays = 400; LastLogonTimestamp = $null }
        New-TestUser 'dave' @{ UnconstrainedDelegation = $true; LastLogonTimestamp = (Get-Date).AddDays(-200) }
        New-TestUser '<script>alert(1)</script>' @{ NoPreAuthRequired = $true }
    )
    $script:Report = [pscustomobject]@{
        ReportType                = 'Domain'
        GeneratedAt               = Get-Date
        BaseDN                    = 'DC=example,DC=com'
        UserStatistics            = [pscustomobject]@{ TotalUsers = 4; Enabled = 4; Disabled = 0; Locked = 0; PasswordDoesNotExpire = 1; PasswordMustChange = 0; PasswordNotRequired = 1; UnconstrainedDelegation = 1; NotTrustedForDelegation = 0; NoPreAuthRequired = 1 }
        GroupStatistics           = [pscustomobject]@{ TotalGroups = 3; BuiltIn = 1; UniversalSecurity = 0; UniversalDistribution = 0; GlobalSecurity = 1; GlobalDistribution = 1; DomainLocalSecurity = 1; DomainLocalDistribution = 0 }
        PrivilegedGroupStatistics = @(
            [pscustomobject]@{ GroupName = 'Domain Admins'; CurrentGroupName = 'Domain Admins'; MemberCount = 2; Found = $true }
            [pscustomobject]@{ GroupName = 'Schema Admins'; CurrentGroupName = $null; MemberCount = 0; Found = $false }
        )
        PrivilegedGroupMembers    = @(
            [pscustomobject]@{ GroupName = 'Domain Admins'; LogonId = 'carol'; Name = 'User carol'; PasswordAgeDays = 400; LastLogonDate = $null; PasswordDoesNotExpire = $true; PasswordReversible = $false; PasswordNotRequired = $true; DistinguishedName = 'CN=carol,OU=Users,DC=example,DC=com' }
        )
    }
}

Describe 'ConvertTo-LdapADAssetReportHtml' {
    It 'renders the expected sections without per-user data' {
        $html = ConvertTo-LdapADAssetReportHtml -Report $script:Report
        $html | Should -BeOfType [string]
        $html | Should -Match '<!doctype html>'
        foreach ($section in 'User statistics', 'Group statistics', 'Privileged groups', 'Privileged group members', 'Caveats', 'DC=example,DC=com') {
            $html | Should -Match ([regex]::Escape($section))
        }
        $html | Should -Match 'IncludeUsers'
        $html | Should -Not -Match 'AS-REP roastable \(enabled\)'
    }

    It 'computes non-user members as MemberCount minus resolved users' {
        $html = ConvertTo-LdapADAssetReportHtml -Report $script:Report
        $html | Should -Match "<td>Domain Admins</td><td>yes</td><td class='n'>2</td><td class='n'>1</td><td class='n'>1</td>"
        $html | Should -Match 'not found'
    }

    It 'flags privileged members' {
        $html = ConvertTo-LdapADAssetReportHtml -Report $script:Report
        $html | Should -Match 'pwd not required'
        $html | Should -Match 'never logged on'
        $html | Should -Match 'pwd 365d\+'
    }

    It 'adds risk lists when the report includes users' {
        $withUsers = $script:Report.PSObject.Copy()
        Add-Member -InputObject $withUsers -MemberType NoteProperty -Name Users -Value $script:Users
        $html = ConvertTo-LdapADAssetReportHtml -Report $withUsers -StaleDays 90 -OldPasswordDays 365
        foreach ($heading in 'Password not required (enabled)', 'AS-REP roastable (enabled)', 'Unconstrained delegation (enabled)', 'Reversible password encryption (enabled)', 'No logon in 90+ days (enabled)', 'Never logged on (enabled)', 'Password older than 365 days (enabled)', 'Password never expires (enabled)', 'Must change password at next logon (enabled)') {
            $html | Should -Match ([regex]::Escape($heading))
        }
        $html | Should -Match "<summary>No logon in 90\+ days \(enabled\)<span class='c'>1</span>"
    }

    It 'HTML-encodes values' {
        $withUsers = $script:Report.PSObject.Copy()
        Add-Member -InputObject $withUsers -MemberType NoteProperty -Name Users -Value $script:Users
        $html = ConvertTo-LdapADAssetReportHtml -Report $withUsers -Title '<b>T</b>'
        $html | Should -Not -Match '<script>alert'
        $html | Should -Match '&lt;script&gt;alert\(1\)&lt;/script&gt;'
        $html | Should -Not -Match '<b>T</b>'
        $html | Should -Match '&lt;b&gt;T&lt;/b&gt;'
    }

    It 'writes to -Path and still returns the HTML' {
        $file = Join-Path $TestDrive 'report.html'
        $html = ConvertTo-LdapADAssetReportHtml -Report $script:Report -Path $file
        Test-Path $file | Should -BeTrue
        (Get-Content $file -Raw).Trim() | Should -Be $html.Trim()
    }

    It 'rejects objects that are not an asset report' {
        { ConvertTo-LdapADAssetReportHtml -Report ([pscustomobject]@{ a = 1 }) } | Should -Throw '*missing*'
    }

    It 'omits every per-account value with -CountsOnly' {
        $withUsers = $script:Report.PSObject.Copy()
        Add-Member -InputObject $withUsers -MemberType NoteProperty -Name Users -Value $script:Users
        $html = ConvertTo-LdapADAssetReportHtml -Report $withUsers -CountsOnly
        foreach ($u in $script:Users) {
            $html | Should -Not -Match ([regex]::Escape([System.Net.WebUtility]::HtmlEncode($u.SamAccountName)))
            $html | Should -Not -Match ([regex]::Escape([System.Net.WebUtility]::HtmlEncode($u.DistinguishedName)))
        }
        $html | Should -Not -Match 'User carol'
        $html | Should -Not -Match "id='pm'"
        $html | Should -Match 'Per-account detail omitted'
        $html | Should -Match "<td>Never logged on \(enabled\)</td><td class='n'>1</td>"
    }

    It 'counts privileged member flags per group with -CountsOnly' {
        $html = ConvertTo-LdapADAssetReportHtml -Report $script:Report -CountsOnly
        $html | Should -Match "<td>Domain Admins</td><td>yes</td><td class='n'>2</td><td class='n'>1</td><td class='n'>1</td><td class='n'>1</td><td class='n'>0</td><td class='n'>1</td><td class='n'>1</td><td class='n'>1</td><td class='n'>0</td>"
        $html | Should -Not -Match 'carol'
    }
}
