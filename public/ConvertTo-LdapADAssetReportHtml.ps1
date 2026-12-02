function ConvertTo-LdapADAssetReportHtml {
    <#
    .SYNOPSIS
    Renders a New-LdapADAssetReport result as a self-contained HTML page.

    .DESCRIPTION
    Produces a single HTML document (inline CSS and JavaScript, no external assets)
    with summary cards, user and group statistics, privileged group details and a
    privileged member table. When the report was created with -IncludeUsers, collapsible
    risk lists for enabled accounts are added as well. Every value is HTML-encoded.

    .PARAMETER Report
    Report object returned by New-LdapADAssetReport.

    .PARAMETER Path
    Optional file to write the HTML to. The HTML string is always returned.

    .PARAMETER StaleDays
    Enabled accounts with no logon for this many days are listed as stale.

    .PARAMETER OldPasswordDays
    Enabled accounts whose password is at least this many days old are listed.

    .PARAMETER Title
    Page heading and document title.

    .PARAMETER CountsOnly
    Leave out every per-account value (logon names, display names, distinguished
    names). Risk lists become a table of counts, privileged groups gain per-flag
    count columns, and the privileged member table is omitted. Use this for a
    report that will be shared or published.

    .EXAMPLE
    $report = New-LdapADAssetReport -Connection $conn -IncludeUsers
    ConvertTo-LdapADAssetReportHtml -Report $report -Path ./ad-report.html

    .EXAMPLE
    ConvertTo-LdapADAssetReportHtml -Report $report -CountsOnly -Path ./ad-report-public.html
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [object]$Report,

        [Parameter()]
        [string]$Path,

        [Parameter()]
        [ValidateRange(1, 36500)]
        [int]$StaleDays = 90,

        [Parameter()]
        [ValidateRange(1, 36500)]
        [int]$OldPasswordDays = 365,

        [Parameter()]
        [string]$Title = 'Active Directory asset report',

        [Parameter()]
        [switch]$CountsOnly
    )

    process {
        foreach ($required in 'UserStatistics', 'GroupStatistics', 'PrivilegedGroupStatistics', 'PrivilegedGroupMembers') {
            if (-not $Report.PSObject.Properties[$required]) {
                throw "Report is missing '$required'. Pass the output of New-LdapADAssetReport."
            }
        }

        $now = if ($Report.GeneratedAt) { [datetime]$Report.GeneratedAt } else { Get-Date }

        function Get-DateText([object]$Value) {
            if ($Value) { ([datetime]$Value).ToString('yyyy-MM-dd') } else { [char]0x2014 }
        }

        $us = $Report.UserStatistics
        $gs = $Report.GroupStatistics
        $privMembers = @($Report.PrivilegedGroupMembers)
        $total = [math]::Max(1, [int]$us.TotalUsers)
        $hasUsers = $null -ne $Report.PSObject.Properties['Users']
        $users = if ($hasUsers) { @($Report.Users) } else { @() }

        $enabled = @($users | Where-Object { $_.Enabled })
        $staleTitle = "No logon in $StaleDays+ days (enabled)"
        $oldPwdTitle = "Password older than $OldPasswordDays days (enabled)"
        $risk = [ordered]@{
            'Password not required (enabled)'                   = @($enabled | Where-Object { $_.PasswordNotRequired })
            'No Kerberos pre-auth / AS-REP roastable (enabled)' = @($enabled | Where-Object { $_.NoPreAuthRequired })
            'Unconstrained delegation (enabled)'                = @($enabled | Where-Object { $_.UnconstrainedDelegation })
            'Reversible password encryption (enabled)'          = @($enabled | Where-Object { $_.PasswordReversible })
            $staleTitle                                         = @($enabled | Where-Object { $_.LastLogonTimestamp -and ($now - [datetime]$_.LastLogonTimestamp).TotalDays -ge $StaleDays })
            'Never logged on (enabled)'                         = @($enabled | Where-Object { -not $_.LastLogonTimestamp })
            $oldPwdTitle                                        = @($enabled | Where-Object { $null -ne $_.PasswordAgeDays -and [int]$_.PasswordAgeDays -ge $OldPasswordDays })
            'Password never expires (enabled)'                  = @($enabled | Where-Object { $_.PasswordDoesNotExpire })
            'Must change password at next logon (enabled)'      = @($enabled | Where-Object { $_.PasswordMustChange })
        }

        $generated = if ($Report.GeneratedAt) { ([datetime]$Report.GeneratedAt).ToString('yyyy-MM-dd HH:mm zzz') } else { '' }
        $uniquePrivileged = @($privMembers | Select-Object -ExpandProperty LogonId -Unique).Count
        $metaHtml = "Base DN <code>$(ConvertTo-LdapHtmlText $Report.BaseDN)</code> &middot; generated $(ConvertTo-LdapHtmlText $generated) by <code>ldap-for-ad</code> <code>New-LdapADAssetReport</code>"

        $cards = @(
            New-LdapHtmlCard -Label 'Users (person)' -Value $us.TotalUsers
            New-LdapHtmlCard -Label 'Enabled' -Value $us.Enabled -Class ok
            New-LdapHtmlCard -Label 'Disabled' -Value $us.Disabled
            New-LdapHtmlCard -Label 'Groups' -Value $gs.TotalGroups
            New-LdapHtmlCard -Label 'Privileged users (direct)' -Value $uniquePrivileged -Class warn
            New-LdapHtmlCard -Label 'Pwd never expires' -Value $us.PasswordDoesNotExpire -Class warn
            New-LdapHtmlCard -Label 'Pwd not required' -Value $us.PasswordNotRequired -Class bad
            New-LdapHtmlCard -Label 'AS-REP roastable' -Value $us.NoPreAuthRequired -Class bad
            New-LdapHtmlCard -Label 'Unconstrained deleg.' -Value $us.UnconstrainedDelegation -Class bad
        )
        if ($hasUsers) {
            $cards += New-LdapHtmlCard -Label "Stale ${StaleDays}d+ (enabled)" -Value $risk[$staleTitle].Count -Class warn
        }

        $body = [System.Text.StringBuilder]::new()
        [void]$body.Append("<div class='grid'>$($cards -join "`n")</div>`n")

        $userRows = foreach ($p in $us.PSObject.Properties) {
            $pct = [math]::Round(100 * [int]$p.Value / $total, 1).ToString([cultureinfo]::InvariantCulture)
            , @($p.Name, @{ Text = $p.Value; Class = 'n' }, @{ Text = "$pct%"; Class = 'n' }, @{ Html = "<div class='bar'><i style='width:$pct%'></i></div>"; Style = 'width:30%' })
        }
        [void]$body.Append('<h2>User statistics</h2>')
        [void]$body.Append((New-LdapHtmlTable -Header 'Metric', 'Count', '% of users', '' -Row $userRows))

        if ($hasUsers -and $CountsOnly) {
            [void]$body.Append('<h2>Risk findings (enabled accounts)</h2>')
            $countRows = foreach ($key in $risk.Keys) { , @($key, @{ Text = @($risk[$key]).Count; Class = 'n' }) }
            [void]$body.Append((New-LdapHtmlTable -Header 'Finding', 'Enabled accounts' -Row $countRows))
        }
        elseif ($hasUsers) {
            [void]$body.Append('<h2>Risk findings (enabled accounts)</h2>')
            foreach ($key in $risk.Keys) {
                $rows = @($risk[$key])
                $table = ''
                if ($rows.Count -gt 0) {
                    $riskRows = foreach ($u in ($rows | Sort-Object SamAccountName)) {
                        , @($u.SamAccountName, $u.DisplayName, @{ Text = $u.PasswordAgeDays; Class = 'n' }, (Get-DateText $u.LastLogonTimestamp), @{ Text = $u.DistinguishedName; Class = 'dn' })
                    }
                    $table = New-LdapHtmlTable -Sortable -Header 'sAMAccountName', 'Display name', 'Pwd age (d)', 'Last logon', 'Distinguished name' -Row $riskRows
                }
                [void]$body.Append((New-LdapHtmlCollapsible -Summary $key -Count $rows.Count -Html $table))
            }
        }
        else {
            [void]$body.Append("<h2>Risk findings</h2><p class='meta'>Not available: re-run <code>New-LdapADAssetReport</code> with <code>-IncludeUsers</code> to add per-account risk lists.</p>")
        }

        $groupRows = foreach ($p in $gs.PSObject.Properties) { , @($p.Name, @{ Text = $p.Value; Class = 'n' }) }
        [void]$body.Append('<h2>Group statistics</h2>')
        [void]$body.Append((New-LdapHtmlTable -Header 'Type', 'Count' -Row $groupRows))

        function Get-MemberFlag([object]$m) {
            $f = @()
            if ($m.PasswordNotRequired) { $f += 'pwd not required' }
            if ($m.PasswordReversible) { $f += 'reversible' }
            if ($m.PasswordDoesNotExpire) { $f += 'never expires' }
            if ($null -ne $m.PasswordAgeDays -and [int]$m.PasswordAgeDays -ge $OldPasswordDays) { $f += "pwd ${OldPasswordDays}d+" }
            if (-not $m.LastLogonDate) { $f += 'never logged on' }
            elseif (($now - [datetime]$m.LastLogonDate).TotalDays -ge $StaleDays) { $f += "stale ${StaleDays}d+" }
            $f
        }
        $flagNames = 'pwd not required', 'reversible', 'never expires', "pwd ${OldPasswordDays}d+", 'never logged on', "stale ${StaleDays}d+"

        $privRows = foreach ($g in @($Report.PrivilegedGroupStatistics)) {
            $groupMembers = @($privMembers | Where-Object GroupName -EQ $g.GroupName)
            $resolved = $groupMembers.Count
            $nonUser = [int]$g.MemberCount - $resolved
            $found = if ($g.Found) { @{ Text = 'yes' } } else { @{ Html = New-LdapHtmlFlag -Text 'not found' } }
            $row = @($g.GroupName, $found, @{ Text = $g.MemberCount; Class = 'n' }, @{ Text = $resolved; Class = 'n' }, @{ Text = $nonUser; Class = 'n' })
            if ($CountsOnly) {
                $memberFlags = @(foreach ($m in $groupMembers) { , @(Get-MemberFlag $m) })
                foreach ($fn in $flagNames) { $row += @{ Text = @($memberFlags | Where-Object { $_ -contains $fn }).Count; Class = 'n' } }
            }
            , $row
        }
        $privHeader = @('Group', 'Found', 'Direct members', 'Resolved user members', 'Non-user members (nested groups, computers, FSPs)')
        if ($CountsOnly) { $privHeader += $flagNames | ForEach-Object { "Users: $_" } }
        [void]$body.Append('<h2>Privileged groups</h2>')
        [void]$body.Append((New-LdapHtmlTable -Header $privHeader -Row $privRows))

        if ($CountsOnly) {
            [void]$body.Append("<h2>Privileged group members (direct user members)</h2><p class='meta'>Per-account detail omitted (<code>-CountsOnly</code>). The flag counts are in the table above.</p>")
        }
        else {
            $badFlags = 'pwd not required', 'reversible'
            $memberRows = foreach ($m in ($privMembers | Sort-Object GroupName, LogonId)) {
                $flags = foreach ($fn in @(Get-MemberFlag $m)) {
                    if ($badFlags -contains $fn) { New-LdapHtmlFlag -Text $fn -Level bad } else { New-LdapHtmlFlag -Text $fn }
                }
                , @($m.GroupName, $m.LogonId, $m.Name, @{ Text = $m.PasswordAgeDays; Class = 'n' }, (Get-DateText $m.LastLogonDate), @{ Html = (@($flags) -join '') }, @{ Text = $m.DistinguishedName; Class = 'dn' })
            }
            [void]$body.Append("<h2>Privileged group members (direct user members)</h2><input class='f' placeholder='Filter...' oninput=`"flt(this,'pm')`">")
            [void]$body.Append((New-LdapHtmlTable -Id 'pm' -Sortable -Header 'Group', 'Logon', 'Name', 'Pwd age (d)', 'Last logon', 'Flags', 'Distinguished name' -Row $memberRows))
        }

        [void]$body.Append(@"
<h2>Caveats (how to read this)</h2><ul class='cav'>
<li><b>Direct membership only.</b> Only direct <i>user</i> members of each privileged group are resolved. Nested groups are counted in &ldquo;non-user members&rdquo; but not expanded, so effective privilege is understated.</li>
<li><b>Locked</b> counts <code>lockoutTime&gt;0</code>, which stays set after the lockout window expires until the next successful logon, so it over-counts current lockouts.</li>
<li><b>lastLogonTimestamp</b> replicates lazily (up to roughly 14 days behind), so &ldquo;stale&rdquo; and &ldquo;never logged on&rdquo; are approximate.</li>
<li><b>Scope.</b> Users are <code>(&amp;(objectClass=user)(objectCategory=person))</code>, so computer accounts and gMSAs are excluded. Groups with more than 1,500 members return a ranged <code>member</code> attribute that this module does not follow.</li>
</ul>
"@)

        $html = New-LdapHtmlDocument -Title $Title -MetaHtml $metaHtml -Body $body.ToString()
        if ($Path) {
            Set-Content -Path $Path -Value $html -Encoding utf8
        }
        $html
    }
}
