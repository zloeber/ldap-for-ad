function New-LdapADAssetReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [Novell.Directory.Ldap.LdapConnection]$Connection,

        [Parameter()]
        [string]$BaseDN,

        [Parameter()]
        [string[]]$PrivilegedGroups = @(
            'Enterprise Admins',
            'Schema Admins',
            'Domain Admins',
            'Administrators',
            'Cert Publishers',
            'Account Operators',
            'Server Operators',
            'Backup Operators',
            'Print Operators'
        ),

        [Parameter()]
        [string]$ExportAllUsersCsvPath,

        [Parameter()]
        [string]$ExportPrivilegedUsersCsvPath,

        [Parameter()]
        [switch]$IncludeUsers
    )

    $context = Resolve-LdapDirectoryContext -Connection $Connection
    if (-not $BaseDN) {
        $BaseDN = $context.BaseDN
    }
    if (-not $BaseDN) {
        throw 'BaseDN was not provided and could not be resolved from rootDSE.'
    }

    $now = Get-Date
    $userAttributes = @(
        'distinguishedName',
        'cn',
        'displayName',
        'name',
        'sAMAccountName',
        'userPrincipalName',
        'userAccountControl',
        'pwdLastSet',
        'lastLogonTimestamp',
        'lockoutTime'
    )
    $groupAttributes = @('distinguishedName', 'cn', 'sAMAccountName', 'groupType', 'member')

    $users = @(Invoke-LdapQuery -Connection $Connection -BaseDN $BaseDN -Filter '(&(objectClass=user)(objectCategory=person))' -Attributes $userAttributes)
    $groups = @(Invoke-LdapQuery -Connection $Connection -BaseDN $BaseDN -Filter '(objectClass=group)' -Attributes $groupAttributes)

    function ConvertFrom-LdapFileTime {
        param([object]$Value)
        if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
        try {
            $num = [int64]$Value
            if ($num -le 0) { return $null }
            [datetime]::FromFileTimeUtc($num).ToLocalTime()
        }
        catch {
            $null
        }
    }

    function Test-LdapUacFlag {
        param([object]$UacValue, [int64]$Flag)
        try {
            $uac = [int64]$UacValue
            (($uac -band $Flag) -eq $Flag)
        }
        catch {
            $false
        }
    }

    $allUsersNormalized = foreach ($user in $users) {
        $pwdLastSet = ConvertFrom-LdapFileTime -Value $user.pwdLastSet
        $lastLogon = ConvertFrom-LdapFileTime -Value $user.lastLogonTimestamp
        $uac = if ($null -ne $user.userAccountControl) { [int64]$user.userAccountControl } else { 0 }
        $lockoutRaw = if ($null -ne $user.lockoutTime) { $user.lockoutTime } else { '0' }
        $pwdLastSetRaw = if ($null -ne $user.pwdLastSet) { $user.pwdLastSet } else { '0' }

        [pscustomobject]@{
            DistinguishedName       = $user.dn
            SamAccountName          = $user.sAMAccountName
            UserPrincipalName       = $user.userPrincipalName
            DisplayName             = $user.displayName
            Enabled                 = -not (Test-LdapUacFlag -UacValue $uac -Flag 2)
            Disabled                = (Test-LdapUacFlag -UacValue $uac -Flag 2)
            Locked                  = (Test-LdapUacFlag -UacValue $uac -Flag 16) -or ([int64]([string]$lockoutRaw) -gt 0)
            PasswordDoesNotExpire   = (Test-LdapUacFlag -UacValue $uac -Flag 65536)
            PasswordMustChange      = ([int64]([string]$pwdLastSetRaw) -eq 0)
            PasswordNotRequired     = (Test-LdapUacFlag -UacValue $uac -Flag 32)
            UnconstrainedDelegation = (Test-LdapUacFlag -UacValue $uac -Flag 524288)
            NotTrustedForDelegation = (Test-LdapUacFlag -UacValue $uac -Flag 1048576)
            NoPreAuthRequired       = (Test-LdapUacFlag -UacValue $uac -Flag 4194304)
            PasswordReversible      = (Test-LdapUacFlag -UacValue $uac -Flag 128)
            PasswordLastSet         = $pwdLastSet
            PasswordAgeDays         = if ($pwdLastSet) { [int](New-TimeSpan -Start $pwdLastSet -End $now).TotalDays } else { $null }
            LastLogonTimestamp      = $lastLogon
        }
    }

    $allUsersNormalized = @($allUsersNormalized)

    $groupStats = [ordered]@{
        TotalGroups             = $groups.Count
        BuiltIn                 = 0
        UniversalSecurity       = 0
        UniversalDistribution   = 0
        GlobalSecurity          = 0
        GlobalDistribution      = 0
        DomainLocalSecurity     = 0
        DomainLocalDistribution = 0
    }

    foreach ($group in $groups) {
        $dn = [string]$group.dn
        if ($dn -like '*,CN=Builtin,*') {
            $groupStats.BuiltIn++
        }

        $groupType = 0
        try { $groupType = [int64]$group.groupType } catch { $groupType = 0 }

        $isSecurity = (($groupType -band 0x80000000) -ne 0)
        $isUniversal = (($groupType -band 0x8) -ne 0)
        $isGlobal = (($groupType -band 0x2) -ne 0)
        $isDomainLocal = (($groupType -band 0x4) -ne 0)

        if ($isUniversal -and $isSecurity) { $groupStats.UniversalSecurity++ }
        elseif ($isUniversal) { $groupStats.UniversalDistribution++ }
        elseif ($isGlobal -and $isSecurity) { $groupStats.GlobalSecurity++ }
        elseif ($isGlobal) { $groupStats.GlobalDistribution++ }
        elseif ($isDomainLocal -and $isSecurity) { $groupStats.DomainLocalSecurity++ }
        elseif ($isDomainLocal) { $groupStats.DomainLocalDistribution++ }
    }

    $privilegedGroupStats = @()
    $privilegedUsers = @()

    foreach ($groupName in $PrivilegedGroups) {
        $group = $groups | Where-Object { $_.cn -eq $groupName -or $_.sAMAccountName -eq $groupName } | Select-Object -First 1
        if (-not $group) {
            $privilegedGroupStats += [pscustomobject]@{
                GroupName        = $groupName
                CurrentGroupName = $null
                MemberCount      = 0
                Found            = $false
            }
            continue
        }

        $members = @()
        if ($null -ne $group.member) {
            if ($group.member -is [array]) {
                $members = @($group.member)
            }
            else {
                $members = @([string]$group.member)
            }
        }

        $privilegedGroupStats += [pscustomobject]@{
            GroupName        = $groupName
            CurrentGroupName = if ($group.sAMAccountName) { $group.sAMAccountName } else { $group.cn }
            MemberCount      = $members.Count
            Found            = $true
        }

        foreach ($memberDn in $members) {
            $escapedMemberDn = Escape-LdapFilterValue -Value ([string]$memberDn)
            $memberResult = Invoke-LdapQuery -Connection $Connection -BaseDN $BaseDN -Filter "(&(objectClass=user)(distinguishedName=$escapedMemberDn))" -Attributes $userAttributes
            if (-not $memberResult) { continue }
            $member = $memberResult[0]

            $uac = if ($null -ne $member.userAccountControl) { [int64]$member.userAccountControl } else { 0 }
            $pwdLastSet = ConvertFrom-LdapFileTime -Value $member.pwdLastSet

            $privilegedUsers += [pscustomobject]@{
                GroupName             = $groupName
                LogonId               = $member.sAMAccountName
                Name                  = if ($member.displayName) { $member.displayName } else { $member.cn }
                PasswordAgeDays       = if ($pwdLastSet) { [int](New-TimeSpan -Start $pwdLastSet -End $now).TotalDays } else { $null }
                LastLogonDate         = ConvertFrom-LdapFileTime -Value $member.lastLogonTimestamp
                PasswordDoesNotExpire = (Test-LdapUacFlag -UacValue $uac -Flag 65536)
                PasswordReversible    = (Test-LdapUacFlag -UacValue $uac -Flag 128)
                PasswordNotRequired   = (Test-LdapUacFlag -UacValue $uac -Flag 32)
                DistinguishedName     = $member.dn
            }
        }
    }

    if ($ExportAllUsersCsvPath) {
        $allUsersNormalized | Export-Csv -Path $ExportAllUsersCsvPath -NoTypeInformation -Encoding UTF8
    }
    if ($ExportPrivilegedUsersCsvPath) {
        $privilegedUsers | Export-Csv -Path $ExportPrivilegedUsersCsvPath -NoTypeInformation -Encoding UTF8
    }

    $report = [pscustomobject]@{
        ReportType                = 'Domain'
        GeneratedAt               = $now
        BaseDN                    = $BaseDN
        UserStatistics            = [pscustomobject]@{
            TotalUsers              = $allUsersNormalized.Count
            Enabled                 = @($allUsersNormalized | Where-Object Enabled).Count
            Disabled                = @($allUsersNormalized | Where-Object Disabled).Count
            Locked                  = @($allUsersNormalized | Where-Object Locked).Count
            PasswordDoesNotExpire   = @($allUsersNormalized | Where-Object PasswordDoesNotExpire).Count
            PasswordMustChange      = @($allUsersNormalized | Where-Object PasswordMustChange).Count
            PasswordNotRequired     = @($allUsersNormalized | Where-Object PasswordNotRequired).Count
            UnconstrainedDelegation = @($allUsersNormalized | Where-Object UnconstrainedDelegation).Count
            NotTrustedForDelegation = @($allUsersNormalized | Where-Object NotTrustedForDelegation).Count
            NoPreAuthRequired       = @($allUsersNormalized | Where-Object NoPreAuthRequired).Count
        }
        GroupStatistics           = [pscustomobject]$groupStats
        PrivilegedGroupStatistics = $privilegedGroupStats
        PrivilegedGroupMembers    = $privilegedUsers
    }
    if ($IncludeUsers) {
        Add-Member -InputObject $report -MemberType NoteProperty -Name Users -Value $allUsersNormalized
    }

    $report
}
