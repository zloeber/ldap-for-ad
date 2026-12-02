function ConvertTo-LdapADTopologyReportHtml {
    <#
    .SYNOPSIS
    Renders a New-LdapADTopologyReport result as a self-contained HTML page.

    .DESCRIPTION
    One HTML file (inline CSS, SVG and JavaScript, no external assets) with:
      - summary cards and a findings list
      - FSMO role map: each role mapped to its owning domain controller and site,
        with orphaned owners flagged
      - a sites-and-services diagram (sites, site links with cost and interval,
        domain controller / global catalog counts, FSMO badges)
      - an expandable section per site (subnets, domain controllers, links)
      - site links, the inter-site replication matrix and every connection
      - trusts, forest details, DNS zones by partition (with records when
        collected) and server lifecycle / hygiene tables.
    Every directory value is HTML-encoded.

    .PARAMETER Report
    Object returned by New-LdapADTopologyReport.

    .PARAMETER Path
    Optional file to write. The HTML string is always returned.

    .PARAMETER Title
    Page heading and document title.

    .PARAMETER ServerRowLimit
    Upper bound on rows in the full server inventory table (0 omits the table).

    .PARAMETER ExcludeDnsRecords
    Omit per-record DNS tables even when the report carries them.

    .EXAMPLE
    New-LdapADTopologyReport -Connection $conn -IncludeDnsRecords |
        ConvertTo-LdapADTopologyReportHtml -Path ./ad-topology.html
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [object]$Report,

        [Parameter()]
        [string]$Path,

        [Parameter()]
        [string]$Title = 'Active Directory topology',

        [Parameter()]
        [ValidateRange(0, 1000000)]
        [int]$ServerRowLimit = 20000,

        [Parameter()]
        [switch]$ExcludeDnsRecords
    )

    process {
        foreach ($required in 'FsmoRoles', 'Sites', 'SiteLinks', 'DomainControllers', 'DnsZones', 'ServerStatistics') {
            if (-not $Report.PSObject.Properties[$required]) {
                throw "Report is missing '$required'. Pass the output of New-LdapADTopologyReport."
            }
        }
        function E([object]$v) { ConvertTo-LdapHtmlText $v }
        function D([object]$v) { if ($null -eq $v -or "$v" -eq '') { '' } else { ([datetime]$v).ToString('yyyy-MM-dd') } }
        function YN([object]$v) { if ($null -eq $v) { '' } elseif ($v) { 'yes' } else { 'no' } }
        function Count([object]$v) { @($v | Where-Object { $null -ne $_ }).Count }

        $fsmoAbbrev = @{
            'Schema master' = 'SM'; 'Domain naming master' = 'DNM'; 'PDC emulator' = 'PDC'; 'RID master' = 'RID'
            'Infrastructure master' = 'IM'; 'Infrastructure master (DomainDnsZones)' = 'IM-D'; 'Infrastructure master (ForestDnsZones)' = 'IM-F'
        }
        function Abbrev([string]$role) { if ($fsmoAbbrev.ContainsKey($role)) { $fsmoAbbrev[$role] } else { $role } }

        $generated = if ($Report.GeneratedAt) { [datetime]$Report.GeneratedAt } else { [datetime]::UtcNow }
        $stats = $Report.ServerStatistics
        $fsmo = @($Report.FsmoRoles)
        $sites = @($Report.Sites)
        $links = @($Report.SiteLinks)
        $dcs = @($Report.DomainControllers)
        $conns = @($Report.ReplicationConnections)
        $trusts = @($Report.Trusts)
        $zones = @($Report.DnsZones)
        $servers = @($Report.Servers)

        # ------------------------------------------------------------ findings
        $findings = [System.Collections.Generic.List[object]]::new()
        function Add-Finding([string]$level, [string]$text) { $findings.Add([pscustomobject]@{ Level = $level; Text = $text }) }

        foreach ($r in $fsmo) {
            if (-not $r.Readable) { Add-Finding 'warn' "$($r.Role): role holder object not readable with this account." }
            elseif (-not $r.OwnerDn) { Add-Finding 'bad' "$($r.Role): no fSMORoleOwner value." }
            elseif ($r.Orphaned) { Add-Finding 'bad' "$($r.Role) is held by '$($r.Server)', which no longer exists in Sites and Services (orphaned owner; seize the role)." }
        }
        $fsmoHolders = @($fsmo | Where-Object Server | ForEach-Object { "$($_.Site)/$($_.Server)" } | Select-Object -Unique)
        if ($fsmoHolders.Count -eq 1 -and $fsmo.Count -gt 0) { Add-Finding 'info' "All $($fsmo.Count) FSMO roles sit on one domain controller ($($fsmoHolders[0]))." }
        $noDc = @($sites | Where-Object { (Count $_.DomainControllers) -eq 0 })
        if ($noDc.Count) { Add-Finding 'info' "$($noDc.Count) site(s) have no domain controller; clients there authenticate across a site link: $(($noDc.Name) -join ', ')." }
        $noGc = @($sites | Where-Object { (Count $_.DomainControllers) -gt 0 -and $_.GlobalCatalogs -eq 0 })
        if ($noGc.Count) { Add-Finding 'warn' "$($noGc.Count) site(s) have domain controllers but no global catalog: $(($noGc.Name) -join ', ')." }
        $noSubnet = @($sites | Where-Object { (Count $_.Subnets) -eq 0 })
        if ($noSubnet.Count) { Add-Finding 'warn' "$($noSubnet.Count) site(s) have no subnet, so no client is assigned to them: $(($noSubnet.Name) -join ', ')." }
        $orphanSubnets = @($Report.Subnets | Where-Object { -not $_.Site })
        if ($orphanSubnets.Count) { Add-Finding 'warn' "$($orphanSubnets.Count) subnet(s) are not associated with a site." }
        $unlinked = @($sites | Where-Object { (Count $_.SiteLinks) -eq 0 })
        if ($unlinked.Count -and $sites.Count -gt 1) { Add-Finding 'bad' "$($unlinked.Count) site(s) belong to no site link and cannot replicate: $(($unlinked.Name) -join ', ')." }
        $noNtds = @($dcs | Where-Object { -not $_.HasNtdsSettings })
        if ($noNtds.Count) { Add-Finding 'warn' "$($noNtds.Count) server object(s) in Sites and Services have no NTDS Settings (leftover from demotion?): $(($noNtds | ForEach-Object { "$($_.Site)/$($_.Name)" }) -join ', ')." }
        $isolated = @($dcs | Where-Object { $_.HasNtdsSettings -and $_.InboundConnections -eq 0 })
        if ($isolated.Count -and $dcs.Count -gt 1) { Add-Finding 'bad' "$($isolated.Count) domain controller(s) have no inbound replication connection: $(($isolated | ForEach-Object { "$($_.Site)/$($_.Name)" }) -join ', ')." }
        $disabledConn = @($conns | Where-Object { -not $_.Enabled })
        if ($disabledConn.Count) { Add-Finding 'warn' "$($disabledConn.Count) replication connection(s) are disabled." }
        $manualConn = @($conns | Where-Object { -not $_.Generated })
        if ($manualConn.Count) { Add-Finding 'info' "$($manualConn.Count) replication connection(s) are manually created (not KCC-managed)." }
        $deadSource = @($conns | Where-Object SourceDeleted)
        if ($deadSource.Count) { Add-Finding 'bad' "$($deadSource.Count) replication connection(s) point at a deleted source DSA." }
        if (-not $Report.TrustContainerReadable) { Add-Finding 'warn' 'The System container was not readable, so trusts may be incomplete.' }
        foreach ($t in $trusts) {
            if ($t.Direction -ne 'Disabled' -and $t.Flags -notcontains 'SID filtering (quarantined)' -and $t.Flags -notcontains 'Within forest' -and $t.Flags -notcontains 'Forest transitive') {
                Add-Finding 'warn' "Trust with $($t.Partner) ($($t.Direction)) has SID filtering off."
            }
        }
        $realZones = @($zones | Where-Object { $_.Kind -in 'Forward', 'Reverse' })
        $conflictZones = @($zones | Where-Object ReplicationConflict)
        if ($conflictZones.Count) { Add-Finding 'bad' "$($conflictZones.Count) DNS zone object(s) are replication-conflict (CNF) copies and should be reconciled and removed: $(($conflictZones | ForEach-Object { "$($_.Name) [$($_.Partition)]" }) -join ', ')." }
        $dupZones = @($zones | Where-Object { $_.Kind -ne 'System' -and -not $_.ReplicationConflict } | Group-Object { $_.Name.ToLowerInvariant() } | Where-Object Count -GT 1)
        if ($dupZones.Count) { Add-Finding 'warn' "$($dupZones.Count) zone name(s) are stored in more than one directory partition. DNS servers load one copy by partition precedence (domain, then DomainDnsZones, then ForestDnsZones), ignore the others and log event 4515 at each service start; delete the unused copy: $(($dupZones | ForEach-Object { "$($_.Name) (" + (($_.Group | ForEach-Object { "$($_.Partition) $($_.Kind)" }) -join ' + ') + ')' }) -join '; ')." }
        $insecure = @($realZones | Where-Object { $_.DynamicUpdate -eq 'Nonsecure and secure' })
        if ($insecure.Count) { Add-Finding 'bad' "$($insecure.Count) DNS zone(s) accept nonsecure dynamic updates: $((($insecure | Select-Object -First 12).Name) -join ', ')$(if ($insecure.Count -gt 12) { ', ...' })." }
        $noAging = @($realZones | Where-Object { $_.DynamicUpdate -ne 'None' -and $_.AgingEnabled -eq $false -and $_.DynamicRecords -gt 0 })
        if ($noAging.Count) { Add-Finding 'warn' "$($noAging.Count) dynamic DNS zone(s) hold dynamic records with aging/scavenging off." }
        $staleDns = ($realZones | Measure-Object StaleDynamicRecords -Sum).Sum
        if ($staleDns) { Add-Finding 'info' "$staleDns dynamic DNS record(s) have not refreshed in $($Report.StaleDays) days." }
        if ($stats.Unsupported) { Add-Finding 'bad' "$($stats.Unsupported) enabled server(s) run an operating system past end of extended support." }
        if ($stats.EndOfSupportSoon) { Add-Finding 'warn' "$($stats.EndOfSupportSoon) enabled server(s) reach end of extended support within $($Report.EndOfSupportSoonDays) days." }
        if ($stats.UnconstrainedDelegation) { Add-Finding 'bad' "$($stats.UnconstrainedDelegation) enabled non-DC server(s) are trusted for unconstrained delegation." }
        if ($stats.ProtocolTransition) { Add-Finding 'warn' "$($stats.ProtocolTransition) enabled server(s) may use protocol transition (TRUSTED_TO_AUTH_FOR_DELEGATION)." }
        if ($stats.LapsSchema -and -not $stats.LapsSchema.Legacy -and -not $stats.LapsSchema.Windows) { Add-Finding 'warn' 'Neither legacy LAPS nor Windows LAPS schema attributes exist; local administrator passwords are not managed by LAPS.' }
        elseif ($stats.EnabledServers -and $stats.WithLaps -lt $stats.EnabledServers) { Add-Finding 'warn' "$($stats.EnabledServers - $stats.WithLaps) enabled server(s) have no LAPS password expiry recorded." }
        if ($stats.Stale) { Add-Finding 'info' "$($stats.Stale) enabled server account(s) have not logged on in $($Report.StaleDays) days (or never)." }
        foreach ($w in @($Report.Warnings)) { Add-Finding 'warn' "Collection: $w" }

        $order = @{ bad = 0; warn = 1; info = 2 }
        $findingsHtml = if ($findings.Count) {
            "<ul class='cav fnd'>" + (($findings | Sort-Object { $order[$_.Level] } | ForEach-Object {
                        $tag = if ($_.Level -eq 'info') { "<span class='flag'>info</span>" } else { New-LdapHtmlFlag -Text $_.Level -Level $_.Level }
                        "<li>$tag $(E $_.Text)</li>"
                    }) -join '') + '</ul>'
        }
        else { "<p class='meta'>No findings.</p>" }

        # --------------------------------------------------------------- cards
        $gcCount = @($dcs | Where-Object IsGlobalCatalog).Count
        $rodcCount = @($dcs | Where-Object IsReadOnly).Count
        $records = ($zones | Measure-Object Records -Sum).Sum
        $cards = @(
            New-LdapHtmlCard -Label 'Sites' -Value $sites.Count
            New-LdapHtmlCard -Label 'Subnets' -Value (Count $Report.Subnets)
            New-LdapHtmlCard -Label 'Site links' -Value $links.Count
            New-LdapHtmlCard -Label 'Domain controllers' -Value @($dcs | Where-Object HasNtdsSettings).Count
            New-LdapHtmlCard -Label 'Global catalogs' -Value $gcCount
            New-LdapHtmlCard -Label 'Read-only DCs' -Value $rodcCount
            New-LdapHtmlCard -Label 'Replication connections' -Value $conns.Count
            New-LdapHtmlCard -Label 'FSMO holders' -Value $fsmoHolders.Count -Class $(if (@($fsmo | Where-Object Orphaned).Count) { 'bad' } else { '' })
            New-LdapHtmlCard -Label 'Trusts' -Value $trusts.Count
            New-LdapHtmlCard -Label 'DNS zones' -Value $realZones.Count
            New-LdapHtmlCard -Label 'DNS records' -Value $records
            New-LdapHtmlCard -Label 'Enabled servers' -Value $stats.EnabledServers
            New-LdapHtmlCard -Label 'Past end of support' -Value $stats.Unsupported -Class $(if ($stats.Unsupported) { 'bad' } else { 'ok' })
            New-LdapHtmlCard -Label "End of support < $($Report.EndOfSupportSoonDays)d" -Value $stats.EndOfSupportSoon -Class $(if ($stats.EndOfSupportSoon) { 'warn' } else { 'ok' })
            New-LdapHtmlCard -Label "Stale servers ($($Report.StaleDays)d)" -Value $stats.Stale -Class $(if ($stats.Stale) { 'warn' } else { 'ok' })
        ) -join ''

        # ---------------------------------------------------------- FSMO table
        $fsmoRows = foreach ($r in $fsmo) {
            $status = if (-not $r.Readable) { New-LdapHtmlFlag 'unreadable' 'warn' } elseif ($r.Orphaned) { New-LdapHtmlFlag 'orphaned' 'bad' } elseif ($r.Server) { "<span class='flag ok'>ok</span>" } else { New-LdapHtmlFlag 'unset' 'bad' }
            , @(
                @{ Html = "<b>$(E $r.Role)</b> <span class='ab'>$(E (Abbrev $r.Role))</span>" }
                $r.Scope
                @{ Html = "<b>$(E $r.Server)</b>" }
                $r.Site
                $r.DnsHostName
                @{ Html = $status }
            )
        }
        $fsmoHtml = New-LdapHtmlTable -Header 'Role', 'Scope', 'Owner', 'Site', 'DNS host name', 'Status' -Row @($fsmoRows)

        # -------------------------------------------------------- site diagram
        $svg = ''
        if ($sites.Count) {
            $n = $sites.Count
            $w = 1000; $nodeW = 168; $nodeH = 62
            $radiusX = [Math]::Max(140, [Math]::Min(390, 60 * $n))
            $radiusY = [Math]::Max(110, [Math]::Min(250, 40 * $n))
            $h = 2 * $radiusY + $nodeH + 90
            $cx = $w / 2; $cy = $h / 2
            $pos = @{}
            # Hub-and-spoke designs: put the site that sits on most links in the centre.
            $degree = @{}
            foreach ($l in $links) { foreach ($m in @($l.Sites)) { $degree[$m] = 1 + [int]$degree[$m] } }
            $hub = $null
            if ($n -ge 4 -and $degree.Count) {
                $top = $degree.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1
                if ($top.Value -ge [Math]::Ceiling($links.Count / 2) -and $top.Value -ge 3) { $hub = $top.Key }
            }
            $ring = @($sites | Where-Object { $_.Name -ne $hub })
            for ($i = 0; $i -lt $ring.Count; $i++) {
                $a = - [Math]::PI / 2 + 2 * [Math]::PI * $i / $ring.Count
                $pos[$ring[$i].Name] = @{ X = $cx + $radiusX * [Math]::Cos($a); Y = $cy + $radiusY * [Math]::Sin($a) }
            }
            if ($hub) { $pos[$hub] = @{ X = $cx; Y = $cy } }
            if ($n -eq 1) { $pos[$sites[0].Name] = @{ X = $cx; Y = $cy } }
            $sb = [System.Text.StringBuilder]::new()
            [void]$sb.Append("<svg class='topo' viewBox='0 0 $w $h' role='img' aria-label='Sites and site links'>")
            $pairSeen = @{}
            foreach ($l in $links) {
                $members = @($l.Sites | Where-Object { $pos.ContainsKey($_) })
                if ($members.Count -lt 2) { continue }
                $cls = if ($l.ChangeNotification) { 'lk ntf' } else { 'lk' }
                $label = "$($l.Cost) / $($l.ReplIntervalMinutes)m"
                $tip = E ("$($l.Name): cost $($l.Cost), every $($l.ReplIntervalMinutes) min" + $(if ($l.ChangeNotification) { ', change notification on' } else { '' }) + " - $($members -join ', ')")
                if ($members.Count -eq 2) {
                    $a = $pos[$members[0]]; $b = $pos[$members[1]]
                    $key = (@($members | Sort-Object) -join '|')
                    $k = [int]$pairSeen[$key]; $pairSeen[$key] = $k + 1
                    # Label 58% of the way from the hub end (or the midpoint) so spoke labels fan out.
                    $t = if ($hub -and $members[1] -eq $hub) { 0.42 } elseif ($hub -and $members[0] -eq $hub) { 0.58 } else { 0.5 }
                    $mx = $a.X + ($b.X - $a.X) * $t; $my = $a.Y + ($b.Y - $a.Y) * $t + 4 + 14 * $k
                    [void]$sb.Append(("<g class='{0}'><title>{1}</title><line x1='{2:0}' y1='{3:0}' x2='{4:0}' y2='{5:0}'/><text x='{6:0}' y='{7:0}'>{8}</text></g>" -f $cls, $tip, $a.X, $a.Y, $b.X, $b.Y, $mx, $my, (E $label)))
                }
                else {
                    $hx = ($members | ForEach-Object { $pos[$_].X } | Measure-Object -Average).Average
                    $hy = ($members | ForEach-Object { $pos[$_].Y } | Measure-Object -Average).Average
                    [void]$sb.Append("<g class='$cls'><title>$tip</title>")
                    foreach ($m in $members) { [void]$sb.Append(("<line x1='{0:0}' y1='{1:0}' x2='{2:0}' y2='{3:0}'/>" -f $hx, $hy, $pos[$m].X, $pos[$m].Y)) }
                    [void]$sb.Append(("<rect class='hub' x='{0:0}' y='{1:0}' width='12' height='12' transform='rotate(45 {2:0} {3:0})'/><text x='{2:0}' y='{4:0}'>{5}</text></g>" -f ($hx - 6), ($hy - 6), $hx, $hy, ($hy - 12), (E "$($l.Name) $label")))
                }
            }
            foreach ($s in $sites) {
                $p = $pos[$s.Name]
                $siteDcs = @($dcs | Where-Object { $_.Site -eq $s.Name -and $_.HasNtdsSettings })
                $roles = @($fsmo | Where-Object { $_.Site -eq $s.Name -and $_.Server } | ForEach-Object { Abbrev $_.Role })
                $cls = 'st'
                if ($siteDcs.Count -eq 0) { $cls += ' nodc' }
                if ($roles.Count) { $cls += ' fsmo' }
                $line2 = if ($siteDcs.Count) { "$($siteDcs.Count) DC · $(@($siteDcs | Where-Object IsGlobalCatalog).Count) GC" + $(if (@($siteDcs | Where-Object IsReadOnly).Count) { " · $(@($siteDcs | Where-Object IsReadOnly).Count) RODC" } else { '' }) } else { 'no DC' }
                $line3 = "$(Count $s.Subnets) subnet(s)"
                $tip = E ("$($s.Name)`nDCs: $((@($siteDcs.Name) -join ', '))`nSubnets: $((@($s.Subnets) -join ', '))" + $(if ($roles.Count) { "`nFSMO: $($roles -join ', ')" } else { '' }))
                [void]$sb.Append(("<g class='{0}'><title>{1}</title><rect x='{2:0}' y='{3:0}' width='{4}' height='{5}' rx='9'/>" -f $cls, $tip, ($p.X - $nodeW / 2), ($p.Y - $nodeH / 2), $nodeW, $nodeH))
                [void]$sb.Append(("<text class='nm' x='{0:0}' y='{1:0}'>{2}</text><text x='{0:0}' y='{3:0}'>{4}</text><text x='{0:0}' y='{5:0}'>{6}</text>" -f $p.X, ($p.Y - 10), (E $s.Name), ($p.Y + 7), (E $line2), ($p.Y + 22), (E $line3)))
                if ($roles.Count) {
                    $badge = E ('FSMO: ' + ($roles -join ' '))
                    $bw = [Math]::Max(60, 6.4 * ('FSMO: ' + ($roles -join ' ')).Length + 12)
                    [void]$sb.Append(("<rect class='fb' x='{0:0}' y='{1:0}' width='{2:0}' height='18' rx='9'/><text class='ft' x='{3:0}' y='{4:0}'>{5}</text>" -f ($p.X - $bw / 2), ($p.Y + $nodeH / 2 - 2), $bw, $p.X, ($p.Y + $nodeH / 2 + 11), $badge))
                }
                [void]$sb.Append('</g>')
            }
            [void]$sb.Append('</svg>')
            $svg = $sb.ToString() + "<p class='meta'>Site links are labelled <code>cost / replication interval</code>; accent lines have change notification on; diamonds join links with more than two sites; dashed boxes are sites without a domain controller. Hover for detail. FSMO: " + (($fsmoAbbrev.GetEnumerator() | Sort-Object Value | ForEach-Object { "<code>$(E $_.Value)</code> $(E $_.Key)" }) -join ', ') + '.</p>'
        }

        # ------------------------------------------------------ per-site detail
        $siteHtml = foreach ($s in $sites) {
            $siteDcs = @($dcs | Where-Object Site -EQ $s.Name)
            $dcRows = foreach ($d in $siteDcs) {
                $flags = @()
                if ($d.IsGlobalCatalog) { $flags += "<span class='flag'>GC</span>" }
                if ($d.IsReadOnly) { $flags += "<span class='flag'>RODC</span>" }
                if (-not $d.HasNtdsSettings) { $flags += New-LdapHtmlFlag 'no NTDS Settings' 'warn' }
                foreach ($role in @($d.FsmoRoles)) { $flags += "<span class='flag fsm'>$(E (Abbrev $role))</span>" }
                , @(
                    @{ Html = "<b>$(E $d.Name)</b>" }
                    $d.DnsHostName
                    $d.OperatingSystem
                    @{ Html = ($flags -join '') }
                    @{ Text = $d.InboundConnections; Class = 'n' }
                    @{ Text = $d.OutboundConnections; Class = 'n' }
                    (D $d.LastLogon)
                )
            }
            $inner = ''
            if ($s.Description -or $s.Location) { $inner += "<p class='meta pad'>$(E (@($s.Description, $s.Location) -ne $null -join ' · '))</p>" }
            $inner += New-LdapHtmlTable -Header 'Domain controller', 'DNS host name', 'Operating system', 'Roles', 'In', 'Out', 'Last logon' -Row @($dcRows)
            $inner += "<p class='meta pad'><b>Subnets:</b> $(if (Count $s.Subnets) { (@($s.Subnets) | ForEach-Object { "<code>$(E $_)</code>" }) -join ' ' } else { 'none' })<br><b>Site links:</b> $(if (Count $s.SiteLinks) { E (@($s.SiteLinks) -join ', ') } else { 'none' })</p>"
            $roles = @($fsmo | Where-Object { $_.Site -eq $s.Name -and $_.Server } | ForEach-Object { Abbrev $_.Role })
            $label = "$($s.Name)  -  $(@($siteDcs | Where-Object HasNtdsSettings).Count) DC, $(Count $s.Subnets) subnet(s)" + $(if ($roles.Count) { "  -  FSMO: $($roles -join ' ')" } else { '' })
            New-LdapHtmlCollapsible -Summary $label -Count $siteDcs.Count -Html $inner -OpenBelow 0
        }

        # ------------------------------------------------- links + replication
        $linkRows = foreach ($l in $links) {
            , @(
                @{ Html = "<b>$(E $l.Name)</b>" }
                $l.Transport
                @{ Text = $l.Cost; Class = 'n' }
                @{ Text = $l.ReplIntervalMinutes; Class = 'n' }
                (YN $l.ChangeNotification)
                (@($l.Sites) -join ', ')
                $l.Description
            )
        }
        $linksHtml = New-LdapHtmlTable -Header 'Site link', 'Transport', 'Cost', 'Interval (min)', 'Change notification', 'Sites', 'Description' -Row @($linkRows) -Sortable

        $siteNames = @($sites.Name)
        $matrixRows = foreach ($to in $siteNames) {
            $cells = @(@{ Html = "<b>$(E $to)</b>" })
            foreach ($from in $siteNames) {
                $c = @($conns | Where-Object { $_.ToSite -eq $to -and $_.FromSite -eq $from }).Count
                $cls = if ($from -eq $to) { 'n self' } elseif ($c) { 'n hit' } else { 'n' }
                $cells += @{ Text = $(if ($c) { $c } else { '' }); Class = $cls }
            }
            , $cells
        }
        $matrixHtml = "<div class='scroll'>" + (New-LdapHtmlTable -Header (@('to \ from') + $siteNames) -Row @($matrixRows)) + '</div>'

        $connRows = foreach ($c in ($conns | Sort-Object ToSite, To, FromSite, From)) {
            $f = @()
            if (-not $c.Generated) { $f += "<span class='flag'>manual</span>" }
            if (-not $c.Enabled) { $f += New-LdapHtmlFlag 'disabled' 'warn' }
            if ($c.SourceDeleted) { $f += New-LdapHtmlFlag 'deleted source' 'bad' }
            if ($c.FromSite -ne $c.ToSite) { $f += "<span class='flag'>inter-site</span>" }
            , @($c.From, $c.FromSite, $c.To, $c.ToSite, @{ Html = ($f -join '') })
        }
        $connHtml = "<input class='f' placeholder='Filter connections...' oninput=""flt(this,'conn')"">" + (New-LdapHtmlTable -Header 'From', 'From site', 'To', 'To site', 'Flags' -Row @($connRows) -Id 'conn' -Sortable)

        # ----------------------------------------------------- trusts + forest
        $trustHtml = if ($trusts.Count) {
            New-LdapHtmlTable -Header 'Partner', 'NetBIOS', 'Direction', 'Type', 'Attributes', 'Created', 'Changed' -Row @(foreach ($t in $trusts) { , @(@{ Html = "<b>$(E $t.Partner)</b>" }, $t.FlatName, $t.Direction, $t.Type, (@($t.Flags) -join ', '), (D $t.Created), (D $t.Changed)) })
        }
        elseif ($Report.TrustContainerReadable) { "<p class='meta'>No trustedDomain objects: this forest has no external, forest or realm trusts (single-domain forest, no parent/child trusts).</p>" }
        else { "<p class='meta'>Trusts could not be read.</p>" }

        $f = $Report.Forest
        $forestRows = @(
            , @('Root domain', $f.RootDomain)
            , @('Forest functional level', $f.ForestFunctionalLevel)
            , @('Domain functional level', $f.DomainFunctionalLevel)
            , @('DC functional level (queried DC)', $f.DcFunctionalLevel)
            , @('Schema version', "$($f.SchemaVersion)$(if ($f.SchemaVersionLabel) { " ($($f.SchemaVersionLabel))" })")
            , @('Domains', (@($f.Domains | ForEach-Object { "$($_.DnsName) ($($_.NetBiosName))" }) -join ', '))
            , @('Alternate UPN suffixes', $(if (Count $f.UpnSuffixes) { @($f.UpnSuffixes) -join ', ' } else { 'none' }))
            , @('Application partitions', (@($f.NamingContexts | Where-Object { $_ -match '^DC=(DomainDnsZones|ForestDnsZones),' } | ForEach-Object { ($_ -split ',')[0] }) -join ', '))
            , @('Enterprise CAs', $(if (Count $f.CertificationAuthorities) { (@($f.CertificationAuthorities | ForEach-Object { "$($_.Name) on $($_.DnsHostName) ($($_.TemplateCount) templates)" }) -join '; ') } else { 'none' }))
        )
        $forestHtml = New-LdapHtmlTable -Header 'Property', 'Value' -Row $forestRows

        # ------------------------------------------------------------------ DNS
        $dnsHtml = foreach ($grp in ($zones | Group-Object Partition)) {
            $zoneParts = foreach ($z in $grp.Group) {
                $types = (@($z.RecordTypes.PSObject.Properties | Sort-Object Value -Descending | ForEach-Object { "$($_.Name) $($_.Value)" }) -join ', ')
                $flags = @()
                if ($z.ReplicationConflict) { $flags += New-LdapHtmlFlag 'replication conflict (CNF)' 'bad' }
                if (Count $z.DuplicateOf) { $flags += New-LdapHtmlFlag "also in $(@($z.DuplicateOf) -join '; ')" 'bad' }
                if ($z.DynamicUpdate -eq 'Nonsecure and secure') { $flags += New-LdapHtmlFlag 'nonsecure updates' 'bad' }
                if ($z.DynamicUpdate -ne 'None' -and $z.AgingEnabled -eq $false -and $z.DynamicRecords -gt 0) { $flags += New-LdapHtmlFlag 'aging off' 'warn' }
                if ($z.StaleDynamicRecords) { $flags += New-LdapHtmlFlag "$($z.StaleDynamicRecords) stale" 'warn' }
                $scopeNames = @($z.ZoneScopes.PSObject.Properties.Name)
                if ($scopeNames.Count) { $flags += "<span class='flag'>scopes: $(E ($scopeNames -join ', '))</span>" }
                if (Count $z.MasterServers) { $flags += "<span class='flag'>masters: $(E (@($z.MasterServers) -join ', '))</span>" }
                $row = "<tr><td><b>$(E $z.Name)</b></td><td>$(E $z.Kind)</td><td>$(E $z.DynamicUpdate)</td><td>$(E (YN $z.AgingEnabled))</td><td class='n'>$(E $z.Records)</td><td class='n'>$(E $z.StaticRecords)</td><td class='n'>$(E $z.DynamicRecords)</td><td>$(E $types)</td><td>$($flags -join '')</td></tr>"
                if (-not $ExcludeDnsRecords -and $z.PSObject.Properties['RecordList'] -and (Count $z.RecordList)) {
                    $recRows = foreach ($r in $z.RecordList) { , @($r.Name, $(if ($r.Scope) { $r.Scope } else { '' }), $r.Type, @{ Text = $r.Data; Class = 'dn' }, @{ Text = $r.Ttl; Class = 'n' }, $(if ($r.Static) { 'static' } else { D $r.Timestamp })) }
                    $row += "<tr class='rec'><td colspan='9'>" + (New-LdapHtmlCollapsible -Summary "Records in $($z.Name)" -Count (Count $z.RecordList) -Html (New-LdapHtmlTable -Header 'Name', 'Scope', 'Type', 'Data', 'TTL', 'Timestamp' -Row @($recRows) -Sortable) -OpenBelow 0) + '</td></tr>'
                }
                $row
            }
            $table = "<table class='s'><tr><th>Zone</th><th>Kind</th><th>Dynamic update</th><th>Aging</th><th>Records</th><th>Static</th><th>Dynamic</th><th>Types</th><th>Flags</th></tr>$($zoneParts -join '')</table>"
            New-LdapHtmlCollapsible -Summary "$($grp.Name) partition" -Count $grp.Count -Html $table -OpenBelow 0
        }

        # -------------------------------------------------------------- servers
        $max = [Math]::Max(1, (@($stats.ByOsFamily) | Measure-Object Count -Maximum).Maximum)
        $osRows = foreach ($o in $stats.ByOsFamily) {
            $state = if ($null -eq $o.Supported) { "<span class='flag'>unknown</span>" } elseif (-not $o.Supported) { New-LdapHtmlFlag 'past end of support' 'bad' } elseif ($o.DaysToEndOfSupport -le $Report.EndOfSupportSoonDays) { New-LdapHtmlFlag "$($o.DaysToEndOfSupport) days left" 'warn' } else { "$($o.DaysToEndOfSupport) days left" }
            , @(@{ Html = "<b>$(E $o.OsFamily)</b>" }, @{ Text = $o.Count; Class = 'n' }, @{ Html = "<div class='bar'><i style='width:$([int](100 * $o.Count / $max))%'></i></div>" }, (D $o.EndOfSupport), @{ Html = $state })
        }
        $osHtml = New-LdapHtmlTable -Header 'Operating system (enabled servers)', 'Count', '', 'End of extended support', 'Status' -Row @($osRows)

        function ServerRows($list) {
            foreach ($s in $list) {
                $f = @()
                if ($s.IsDomainController) { $f += "<span class='flag'>$(if ($s.IsReadOnlyDC) { 'RODC' } else { 'DC' })</span>" }
                if (-not $s.Enabled) { $f += "<span class='flag'>disabled</span>" }
                if ($s.Supported -eq $false) { $f += New-LdapHtmlFlag 'unsupported OS' 'bad' } elseif ($s.Supported -and $s.DaysToEndOfSupport -le $Report.EndOfSupportSoonDays) { $f += New-LdapHtmlFlag 'EOS soon' 'warn' }
                if ($s.UnconstrainedDelegation) { $f += New-LdapHtmlFlag 'unconstrained delegation' 'bad' }
                if ($s.ProtocolTransition) { $f += New-LdapHtmlFlag 'protocol transition' 'warn' }
                if ($s.ConstrainedDelegation) { $f += "<span class='flag'>constrained delegation</span>" }
                if ($s.Enabled -and $s.Stale) { $f += New-LdapHtmlFlag $(if ($s.NeverLoggedOn) { 'never logged on' } else { 'stale' }) 'warn' }
                , @(@{ Html = "<b>$(E $s.Name)</b>" }, $s.OperatingSystem, (D $s.EndOfSupport), (D $s.LastLogon), @{ Text = $s.PasswordAgeDays; Class = 'n' }, @{ Text = $s.OrganizationalUnit; Class = 'dn' }, @{ Html = ($f -join '') })
            }
        }
        $sHead = 'Name', 'Operating system', 'End of support', 'Last logon', 'Pwd age (d)', 'Container', 'Flags'
        $enabled = @($servers | Where-Object Enabled)
        $risk = @(
            @{ T = 'Past end of extended support'; L = @($enabled | Where-Object { $_.Supported -eq $false }) }
            @{ T = "End of extended support within $($Report.EndOfSupportSoonDays) days"; L = @($enabled | Where-Object { $_.Supported -and $_.DaysToEndOfSupport -le $Report.EndOfSupportSoonDays }) }
            @{ T = 'Unconstrained delegation (non-DC)'; L = @($enabled | Where-Object UnconstrainedDelegation) }
            @{ T = 'Protocol transition / constrained delegation'; L = @($enabled | Where-Object { $_.ProtocolTransition -or $_.ConstrainedDelegation }) }
            @{ T = "Stale or never logged on ($($Report.StaleDays)d)"; L = @($enabled | Where-Object Stale) }
        )
        $riskHtml = foreach ($r in $risk) { New-LdapHtmlCollapsible -Summary $r.T -Count $r.L.Count -Html (New-LdapHtmlTable -Header $sHead -Row @(ServerRows ($r.L | Sort-Object Name)) -Sortable) -OpenBelow 10 }

        $staleByOu = @($enabled | Where-Object Stale | Group-Object { ($_.OrganizationalUnit -split ',' | Where-Object { $_ -like 'OU=*' } | Select-Object -Last 1) -replace '^OU=', '' } | Sort-Object Count -Descending | Select-Object -First 15)
        $ouHtml = if ($staleByOu.Count) { New-LdapHtmlTable -Header 'Top-level OU', 'Stale enabled servers' -Row @($staleByOu | ForEach-Object { , @($(if ($_.Name) { $_.Name } else { '(container, no OU)' }), @{ Text = $_.Count; Class = 'n' }) }) } else { '' }

        $lapsLine = if ($stats.LapsSchema) { "LAPS schema: legacy $(YN $stats.LapsSchema.Legacy), Windows LAPS $(YN $stats.LapsSchema.Windows); servers with a LAPS expiry: $($stats.WithLaps) of $($stats.EnabledServers)." } else { '' }

        $allServersHtml = ''
        if ($ServerRowLimit -gt 0 -and $servers.Count) {
            $shown = @($servers | Sort-Object Name | Select-Object -First $ServerRowLimit)
            $allServersHtml = New-LdapHtmlCollapsible -Summary "All server accounts$(if ($shown.Count -lt $servers.Count) { " (first $($shown.Count))" })" -Count $servers.Count -OpenBelow 0 -Html ("<input class='f' placeholder='Filter servers...' oninput=""flt(this,'srv')"">" + (New-LdapHtmlTable -Header $sHead -Row @(ServerRows $shown) -Id 'srv' -Sortable))
        }

        # ----------------------------------------------------------- assemble
        $body = @"
<div class='grid'>$cards</div>
<h2>Findings</h2>$findingsHtml
<h2>FSMO roles</h2>$fsmoHtml
<h2>Sites and services</h2>$svg
$($siteHtml -join "`n")
<h2>Site links</h2>$linksHtml
<p class='meta'>$(E $Report.SiteLinkBridges) site link bridge object(s).</p>
<h2>Replication</h2>
<p class='meta'>Inbound replication connections between sites (rows receive from columns; the diagonal is intra-site).</p>
$matrixHtml
$(New-LdapHtmlCollapsible -Summary 'All replication connections' -Count $conns.Count -Html $connHtml -OpenBelow 0)
<h2>Trusts</h2>$trustHtml
<h2>Forest and domain</h2>$forestHtml
<h2>DNS zones</h2>
<p class='meta'>AD-integrated zones by partition. Record counts exclude tombstoned nodes; a dynamic record is stale when its timestamp is older than $($Report.StaleDays) days.</p>
$($dnsHtml -join "`n")
<h2>Servers</h2>
$osHtml
<p class='meta'>$(E $lapsLine) $(E $stats.Workstations) workstation and $(E $stats.NoOperatingSystem) OS-less computer account(s) are excluded.</p>
$($riskHtml -join "`n")
$(if ($ouHtml) { "<h3>Stale enabled servers by top-level OU</h3>$ouHtml" })
$allServersHtml
"@
        $style = @'
svg.topo{width:100%;height:auto;background:var(--card);border:1px solid var(--bd);border-radius:10px;margin:6px 0}
svg.topo text{font:12px -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;fill:var(--mut);text-anchor:middle}
svg.topo .lk line{stroke:var(--mut);stroke-width:1.6;opacity:.65}svg.topo .lk.ntf line{stroke:var(--acc);opacity:.9}
svg.topo .lk text{font-size:11px;paint-order:stroke;stroke:var(--card);stroke-width:4px}svg.topo .hub{fill:var(--mut)}
svg.topo .st rect{fill:var(--bg);stroke:var(--acc);stroke-width:1.5}svg.topo .st.nodc rect{stroke:var(--mut);stroke-dasharray:4 3}
svg.topo .st.fsmo>rect:first-of-type{stroke:var(--warn);stroke-width:2.4}svg.topo .st text.nm{fill:var(--fg);font-weight:650;font-size:13px}
svg.topo .st rect.fb{fill:var(--warn);stroke:none}svg.topo .st text.ft{fill:#1b1f27;font-size:10.5px;font-weight:650}
.flag.ok{color:var(--ok);border-color:var(--ok)}.flag.fsm{color:var(--warn);border-color:var(--warn)}.ab{color:var(--mut);font-size:11px}
.pad{padding:4px 12px}.scroll{overflow-x:auto}td.self{color:var(--mut)}td.hit{color:var(--acc);font-weight:650}tr.rec>td{padding:0 6px}tr.rec details{margin:4px 0}
ul.fnd{color:var(--fg)}h3{font-size:14px;margin:18px 0 8px}
'@
        $meta = "Generated <code>$(E $generated.ToString('yyyy-MM-dd HH:mm')) UTC</code>$(if ($Report.Server) { " from <code>$(E $Report.Server)</code>" }) · base <code>$(E $Report.BaseDN)</code> · read-only LDAP"
        $html = New-LdapHtmlDocument -Title $Title -MetaHtml $meta -Style $style -Body $body
        if ($Path) { Set-Content -LiteralPath $Path -Value $html -Encoding utf8 }
        $html
    }
}
