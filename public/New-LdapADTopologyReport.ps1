function New-LdapADTopologyReport {
    <#
    .SYNOPSIS
    Builds a read-only Active Directory topology report over LDAP.

    .DESCRIPTION
    Collects, with ordinary read access only:
      - Forest and domain: functional levels, schema version, domains in the
        forest, UPN suffixes, certification authorities (enrollment services).
      - FSMO roles: the five forest/domain roles plus the DNS application
        partition infrastructure masters, each mapped from its NTDS Settings
        owner to server, site and DNS host name (orphaned owners flagged).
      - Sites and services: sites, subnets, site links, site link bridges,
        domain controllers (GC / RODC), replication connections.
      - Trusts: trustedDomain objects with decoded direction, type and flags.
      - DNS: AD-integrated zones in DomainDnsZones, ForestDnsZones and the
        legacy System container, with dynamic-update and aging settings and
        decoded record counts (-IncludeDnsRecords adds every record).
      - Servers: computer objects running a server OS (and every DC), with
        support-lifecycle status, staleness, delegation and LAPS flags.

    Nothing is written to the directory.

    .PARAMETER Connection
    An LdapConnection from New-LdapADConnection / New-LdapConnection.

    .PARAMETER BaseDN
    Domain naming context. Read from the rootDSE when omitted.

    .PARAMETER StaleDays
    A computer whose lastLogonTimestamp is older than this is stale; a dynamic
    DNS record whose timestamp is older than this is counted as stale.

    .PARAMETER EndOfSupportSoonDays
    Servers whose OS reaches end of extended support within this many days are flagged.

    .PARAMETER OperatingSystemEndOfSupport
    Ordered map of operatingSystem match pattern -> last day of extended
    support. Defaults are Microsoft lifecycle dates (learn.microsoft.com/lifecycle);
    override to add products or ESU coverage.

    .PARAMETER IncludeDnsRecords
    Adds every decoded DNS record to each zone (Records property).

    .EXAMPLE
    $conn = New-LdapADConnection -Server dc01.example.com -Credential $cred
    $topology = New-LdapADTopologyReport -Connection $conn -IncludeDnsRecords
    $topology | ConvertTo-LdapADTopologyReportHtml -Path ./ad-topology.html
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [Novell.Directory.Ldap.LdapConnection]$Connection,

        [Parameter()]
        [string]$BaseDN,

        [Parameter()]
        [int]$StaleDays = 90,

        [Parameter()]
        [int]$EndOfSupportSoonDays = 180,

        [Parameter()]
        [System.Collections.Specialized.OrderedDictionary]$OperatingSystemEndOfSupport = ([ordered]@{
                'Windows Server 2025' = [datetime]'2034-11-14'
                'Windows Server 2022' = [datetime]'2031-10-14'
                'Windows Server 2019' = [datetime]'2029-01-09'
                'Windows Server 2016' = [datetime]'2027-01-12'
                'Windows Server 2012' = [datetime]'2023-10-10'
                'Windows Server 2008' = [datetime]'2020-01-14'
                'Windows Server 2003' = [datetime]'2015-07-14'
                'Windows 2000 Server' = [datetime]'2010-07-13'
            }),

        [Parameter()]
        [switch]$IncludeDnsRecords
    )

    $now = [datetime]::UtcNow
    $warnings = [System.Collections.Generic.List[string]]::new()
    $sub = [Novell.Directory.Ldap.LdapConnection]::ScopeSub
    $one = [Novell.Directory.Ldap.LdapConnection]::ScopeOne
    $base = [Novell.Directory.Ldap.LdapConnection]::ScopeBase

    function Find-Entry {
        param([string]$SearchBase, [string]$Filter, [string[]]$Attributes, [int]$SearchScope = $sub, [string]$What)
        try {
            return @(Invoke-LdapQuery -Connection $Connection -BaseDN $SearchBase -Filter $Filter -Attributes $Attributes -Scope $SearchScope -Raw $true)
        }
        catch {
            $warnings.Add("$What unreadable: $($_.Exception.GetBaseException().Message)")
            return @()
        }
    }
    function V { param($Entry, [string]$Name) Get-LdapEntryValue -Entry $Entry -Name $Name }
    function VA { param($Entry, [string]$Name) $v = Get-LdapEntryValue -Entry $Entry -Name $Name -All; if ($null -ne $v) { foreach ($x in $v) { $x } } }
    function I { param($Entry, [string]$Name, [int64]$Default = 0) $v = V $Entry $Name; $n = [int64]0; if ([int64]::TryParse("$v", [ref]$n)) { $n } else { $Default } }

    # ---------------------------------------------------------------- rootDSE
    $rootAttrs = @('defaultNamingContext', 'configurationNamingContext', 'schemaNamingContext', 'rootDomainNamingContext', 'namingContexts', 'dnsHostName', 'domainFunctionality', 'forestFunctionality', 'domainControllerFunctionality')
    $root = Find-Entry -SearchBase '' -Filter '(objectClass=*)' -Attributes $rootAttrs -SearchScope $base -What 'rootDSE' | Select-Object -First 1
    if (-not $BaseDN) {
        if (-not $root) { throw 'BaseDN not supplied and the rootDSE could not be read.' }
        $BaseDN = V $root 'defaultNamingContext'
    }
    $configNC = if ($root) { V $root 'configurationNamingContext' } else { "CN=Configuration,$BaseDN" }
    $schemaNC = if ($root) { V $root 'schemaNamingContext' } else { "CN=Schema,$configNC" }
    $namingContexts = if ($root) { @(VA $root 'namingContexts') } else { @() }

    $levelNames = @{ 0 = '2000'; 1 = '2003 interim'; 2 = '2003'; 3 = '2008'; 4 = '2008 R2'; 5 = '2012'; 6 = '2012 R2'; 7 = '2016'; 10 = '2025' }
    $schemaNames = @{ 13 = '2000'; 30 = '2003'; 31 = '2003 R2'; 44 = '2008'; 47 = '2008 R2'; 56 = '2012'; 69 = '2012 R2'; 87 = '2016'; 88 = '2019 / 2022'; 91 = '2025' }
    function LevelName($v) { if ($null -eq $v -or "$v" -eq '') { return $null } $k = [int]$v; if ($levelNames.ContainsKey($k)) { "Windows Server $($levelNames[$k]) ($k)" } else { "$k" } }

    $schemaHead = Find-Entry -SearchBase $schemaNC -Filter '(objectClass=*)' -Attributes @('objectVersion', 'fSMORoleOwner') -SearchScope $base -What 'schema head' | Select-Object -First 1
    $schemaVersion = if ($schemaHead) { [int](I $schemaHead 'objectVersion') } else { $null }

    $partitions = Find-Entry -SearchBase "CN=Partitions,$configNC" -Filter '(objectClass=*)' -Attributes @('uPNSuffixes', 'fSMORoleOwner') -SearchScope $base -What 'partitions container' | Select-Object -First 1
    $domains = foreach ($x in (Find-Entry -SearchBase "CN=Partitions,$configNC" -Filter '(&(objectClass=crossRef)(systemFlags:1.2.840.113556.1.4.803:=2))' -Attributes @('dnsRoot', 'nETBIOSName', 'nCName', 'trustParent') -What 'domain crossRefs')) {
        [pscustomobject]@{
            DnsName       = V $x 'dnsRoot'
            NetBiosName   = V $x 'nETBIOSName'
            NamingContext = V $x 'nCName'
            ParentDomain  = V $x 'trustParent'
        }
    }

    # ---------------------------------------------------- sites and services
    $sitesDN = "CN=Sites,$configNC"
    $siteEntries = Find-Entry -SearchBase $sitesDN -Filter '(objectClass=site)' -Attributes @('cn', 'description', 'location', 'whenCreated') -SearchScope $one -What 'sites'
    $subnetEntries = Find-Entry -SearchBase "CN=Subnets,$sitesDN" -Filter '(objectClass=subnet)' -Attributes @('cn', 'siteObject', 'location', 'description') -What 'subnets'
    $linkEntries = Find-Entry -SearchBase "CN=Inter-Site Transports,$sitesDN" -Filter '(objectClass=siteLink)' -Attributes @('cn', 'cost', 'replInterval', 'siteList', 'options', 'description') -What 'site links'
    $bridgeEntries = Find-Entry -SearchBase "CN=Inter-Site Transports,$sitesDN" -Filter '(objectClass=siteLinkBridge)' -Attributes @('cn', 'siteLinkList') -What 'site link bridges'
    $serverEntries = Find-Entry -SearchBase $sitesDN -Filter '(objectClass=server)' -Attributes @('cn', 'dNSHostName', 'serverReference') -What 'site server objects'
    $dsaEntries = Find-Entry -SearchBase $sitesDN -Filter '(objectClass=nTDSDSA)' -Attributes @('options', 'msDS-isRODC') -What 'NTDS Settings'
    $connEntries = Find-Entry -SearchBase $sitesDN -Filter '(objectClass=nTDSConnection)' -Attributes @('fromServer', 'options', 'enabledConnection') -What 'replication connections'

    # site DN -> name
    $siteNameByDn = @{}
    foreach ($s in $siteEntries) { $siteNameByDn[$s.DN.ToLowerInvariant()] = V $s 'cn' }
    function SiteOf([string]$dn) {
        # ...,CN=Servers,CN=<site>,CN=Sites,CN=Configuration,...
        if ($dn -match ',CN=Servers,CN=((?:\\.|[^,])*),CN=Sites,') { return ($Matches[1] -replace '\\(.)', '$1') }
        return $null
    }

    # NTDS Settings DN (lower) -> dsa
    $dsaByDn = @{}
    foreach ($d in $dsaEntries) {
        $opts = I $d 'options'
        $dsaByDn[$d.DN.ToLowerInvariant()] = [pscustomobject]@{
            IsGlobalCatalog = (($opts -band 1) -ne 0)
            IsReadOnly      = ((V $d 'msDS-isRODC') -eq 'TRUE')
        }
    }

    $connections = foreach ($c in $connEntries) {
        $toNtds = Get-LdapDnParent $c.DN
        $fromNtds = V $c 'fromServer'
        $fromServerDn = if ($fromNtds) { Get-LdapDnParent $fromNtds } else { '' }
        $toServerDn = Get-LdapDnParent $toNtds
        $opts = I $c 'options'
        [pscustomobject]@{
            From          = $(if ($fromServerDn) { Get-LdapDnLeafValue $fromServerDn } else { '(unknown)' })
            FromSite      = SiteOf $fromServerDn
            To            = Get-LdapDnLeafValue $toServerDn
            ToSite        = SiteOf $toServerDn
            Generated     = (($opts -band 1) -ne 0)
            Enabled       = ((V $c 'enabledConnection') -ne 'FALSE')
            SourceDeleted = ("$fromNtds" -match '\\0ADEL|DEL:')
        }
    }
    $connections = @($connections)

    # DC computer objects (writable DCs carry UAC 8192, RODCs 67108864)
    $computerAttrs = @('name', 'dNSHostName', 'operatingSystem', 'operatingSystemVersion', 'userAccountControl', 'lastLogonTimestamp', 'pwdLastSet', 'whenCreated', 'msDS-AllowedToDelegateTo', 'ms-Mcs-AdmPwdExpirationTime', 'msLAPS-PasswordExpirationTime', 'primaryGroupID')
    $computerEntries = Find-Entry -SearchBase $BaseDN -Filter '(objectCategory=computer)' -Attributes $computerAttrs -What 'computers'
    $computerByDn = @{}
    foreach ($c in $computerEntries) { $computerByDn[$c.DN.ToLowerInvariant()] = $c }

    # ------------------------------------------------------------- FSMO roles
    $fsmoTargets = [ordered]@{
        'Schema master'         = @{ Dn = $schemaNC; Scope = 'Forest' }
        'Domain naming master'  = @{ Dn = "CN=Partitions,$configNC"; Scope = 'Forest' }
        'PDC emulator'          = @{ Dn = $BaseDN; Scope = 'Domain' }
        'RID master'            = @{ Dn = ('CN=RID Manager$,CN=System,' + $BaseDN); Scope = 'Domain' }
        'Infrastructure master' = @{ Dn = "CN=Infrastructure,$BaseDN"; Scope = 'Domain' }
    }
    foreach ($nc in $namingContexts) {
        if ($nc -match '^DC=(DomainDnsZones|ForestDnsZones),') {
            $fsmoTargets["Infrastructure master ($($Matches[1]))"] = @{ Dn = "CN=Infrastructure,$nc"; Scope = 'Application partition' }
        }
    }
    $serverByDn = @{}
    foreach ($s in $serverEntries) { $serverByDn[$s.DN.ToLowerInvariant()] = $s }

    $fsmo = foreach ($role in $fsmoTargets.Keys) {
        $t = $fsmoTargets[$role]
        $holder = Find-Entry -SearchBase $t.Dn -Filter '(objectClass=*)' -Attributes @('fSMORoleOwner') -SearchScope $base -What "FSMO $role" | Select-Object -First 1
        $owner = if ($holder) { V $holder 'fSMORoleOwner' } else { $null }
        $serverDn = if ($owner) { Get-LdapDnParent $owner } else { '' }
        $srv = if ($serverDn) { $serverByDn[$serverDn.ToLowerInvariant()] } else { $null }
        [pscustomobject]@{
            Role        = $role
            Scope       = $t.Scope
            Server      = $(if ($serverDn) { Get-LdapDnLeafValue $serverDn } else { $null })
            Site        = $(if ($serverDn) { SiteOf $serverDn } else { $null })
            DnsHostName = $(if ($srv) { V $srv 'dNSHostName' } else { $null })
            Orphaned    = [bool]($owner -and ($owner -match '\\0ADEL|DEL:' -or -not $srv))
            Readable    = [bool]$holder
            OwnerDn     = $owner
        }
    }
    $fsmo = @($fsmo)

    # ------------------------------------------------------ domain controllers
    $domainControllers = foreach ($s in $serverEntries) {
        $name = V $s 'cn'
        $ntds = ("CN=NTDS Settings," + $s.DN).ToLowerInvariant()
        $dsa = $dsaByDn[$ntds]
        $ref = V $s 'serverReference'
        $comp = if ($ref) { $computerByDn[$ref.ToLowerInvariant()] } else { $null }
        $site = SiteOf $s.DN
        [pscustomobject]@{
            Name                = $name
            Site                = $site
            DnsHostName         = V $s 'dNSHostName'
            HasNtdsSettings     = [bool]$dsa
            IsGlobalCatalog     = [bool]($dsa -and $dsa.IsGlobalCatalog)
            IsReadOnly          = [bool]($dsa -and $dsa.IsReadOnly)
            OperatingSystem     = $(if ($comp) { V $comp 'operatingSystem' } else { $null })
            ComputerFound       = [bool]$comp
            LastLogon           = $(if ($comp) { ConvertFrom-LdapFileTimeValue (V $comp 'lastLogonTimestamp') } else { $null })
            FsmoRoles           = @($fsmo | Where-Object { $_.Server -eq $name -and $_.Site -eq $site } | ForEach-Object Role)
            InboundConnections  = @($connections | Where-Object { $_.To -eq $name -and $_.ToSite -eq $site }).Count
            OutboundConnections = @($connections | Where-Object { $_.From -eq $name -and $_.FromSite -eq $site }).Count
        }
    }
    $domainControllers = @($domainControllers | Sort-Object Site, Name)

    $subnets = @(foreach ($n in $subnetEntries) {
            $siteDn = V $n 'siteObject'
            [pscustomobject]@{
                Name        = V $n 'cn'
                Site        = $(if ($siteDn) { Get-LdapDnLeafValue $siteDn } else { $null })
                Location    = V $n 'location'
                Description = V $n 'description'
            }
        }) | Sort-Object Site, Name

    $siteLinks = @(foreach ($l in $linkEntries) {
            $opts = I $l 'options'
            $members = @(VA $l 'siteList' | ForEach-Object { Get-LdapDnLeafValue $_ })
            [pscustomobject]@{
                Name                = V $l 'cn'
                Transport           = Get-LdapDnLeafValue (Get-LdapDnParent $l.DN)
                Cost                = [int](I $l 'cost' 100)
                ReplIntervalMinutes = [int](I $l 'replInterval' 180)
                ChangeNotification  = (($opts -band 1) -ne 0)
                Sites               = $members
                Description         = V $l 'description'
            }
        }) | Sort-Object Name

    $sites = @(foreach ($s in $siteEntries) {
            $name = V $s 'cn'
            $dcs = @($domainControllers | Where-Object { $_.Site -eq $name -and $_.HasNtdsSettings })
            [pscustomobject]@{
                Name              = $name
                Description       = V $s 'description'
                Location          = V $s 'location'
                Subnets           = @($subnets | Where-Object Site -EQ $name | ForEach-Object Name)
                DomainControllers = @($dcs | ForEach-Object Name)
                GlobalCatalogs    = @($dcs | Where-Object IsGlobalCatalog).Count
                SiteLinks         = @($siteLinks | Where-Object { $_.Sites -contains $name } | ForEach-Object Name)
                Created           = ConvertFrom-LdapGeneralizedTime (V $s 'whenCreated')
            }
        }) | Sort-Object Name

    # ------------------------------------------------------------------ trusts
    $systemDn = "CN=System,$BaseDN"
    $systemChildren = Find-Entry -SearchBase $systemDn -Filter '(objectClass=*)' -Attributes @('cn') -SearchScope $one -What 'System container'
    $trustEntries = Find-Entry -SearchBase $systemDn -Filter '(objectClass=trustedDomain)' -Attributes @('cn', 'flatName', 'trustPartner', 'trustDirection', 'trustType', 'trustAttributes', 'whenCreated', 'whenChanged') -What 'trusts'
    $trusts = @(foreach ($t in $trustEntries) {
            $attr = I $t 'trustAttributes'
            $flags = @()
            if ($attr -band 0x1) { $flags += 'Non-transitive' }
            if ($attr -band 0x2) { $flags += 'Uplevel only' }
            if ($attr -band 0x4) { $flags += 'SID filtering (quarantined)' }
            if ($attr -band 0x8) { $flags += 'Forest transitive' }
            if ($attr -band 0x10) { $flags += 'Selective authentication' }
            if ($attr -band 0x20) { $flags += 'Within forest' }
            if ($attr -band 0x40) { $flags += 'Treat as external' }
            if ($attr -band 0x80) { $flags += 'Uses RC4' }
            if ($attr -band 0x200) { $flags += 'No TGT delegation' }
            if ($attr -band 0x400) { $flags += 'PIM trust' }
            [pscustomobject]@{
                Partner   = V $t 'trustPartner'
                FlatName  = V $t 'flatName'
                Direction = switch ([int](I $t 'trustDirection')) { 0 { 'Disabled' } 1 { 'Inbound' } 2 { 'Outbound' } 3 { 'Bidirectional' } default { 'Unknown' } }
                Type      = switch ([int](I $t 'trustType')) { 1 { 'Downlevel (NT4 / external)' } 2 { 'Uplevel (Active Directory)' } 3 { 'MIT Kerberos realm' } 4 { 'DCE' } 5 { 'Azure AD' } default { 'Unknown' } }
                Flags     = $flags
                Created   = ConvertFrom-LdapGeneralizedTime (V $t 'whenCreated')
                Changed   = ConvertFrom-LdapGeneralizedTime (V $t 'whenChanged')
            }
        })

    # --------------------------------------------- certification authorities
    $caEntries = Find-Entry -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC" -Filter '(objectClass=pKIEnrollmentService)' -Attributes @('cn', 'dNSHostName', 'certificateTemplates') -What 'enrollment services'
    $cas = @(foreach ($c in $caEntries) {
            [pscustomobject]@{
                Name          = V $c 'cn'
                DnsHostName   = V $c 'dNSHostName'
                TemplateCount = @(VA $c 'certificateTemplates').Count
            }
        })

    # --------------------------------------------------------------------- DNS
    $dnsPartitions = [ordered]@{}
    foreach ($nc in $namingContexts) {
        if ($nc -match '^DC=(DomainDnsZones|ForestDnsZones),') { $dnsPartitions[$Matches[1]] = "CN=MicrosoftDNS,$nc" }
    }
    $dnsPartitions['Legacy (System)'] = "CN=MicrosoftDNS,CN=System,$BaseDN"

    $staleCutoff = $now.AddDays(-$StaleDays)
    $zones = [System.Collections.Generic.List[object]]::new()
    foreach ($label in $dnsPartitions.Keys) {
        $pdn = $dnsPartitions[$label]
        $zoneEntries = Find-Entry -SearchBase $pdn -Filter '(objectClass=dnsZone)' -Attributes @('name', 'dnsProperty', 'whenCreated', 'whenChanged') -SearchScope $one -What "DNS zones in $label"
        if ($zoneEntries.Count -eq 0) { continue }
        $nodeEntries = Find-Entry -SearchBase $pdn -Filter '(objectClass=dnsNode)' -Attributes @('name', 'dnsRecord', 'dNSTombstoned') -What "DNS nodes in $label"
        $nodesByZone = @{}
        foreach ($n in $nodeEntries) {
            # Map to the zone component (DC=<zone>,CN=MicrosoftDNS,...) so nodes inside
            # DNS-policy zone scopes (CN=<scope>,CN=ZoneScopeContainer,DC=<zone>,...) count too.
            $zk = if ($n.DN -match '(DC=(?:\\.|[^,])*,CN=MicrosoftDNS,.+)$') { $Matches[1].ToLowerInvariant() } else { (Get-LdapDnParent $n.DN).ToLowerInvariant() }
            if (-not $nodesByZone.ContainsKey($zk)) { $nodesByZone[$zk] = [System.Collections.Generic.List[object]]::new() }
            $nodesByZone[$zk].Add($n)
        }
        foreach ($z in $zoneEntries) {
            $zname = V $z 'name'
            # Replication-conflict objects carry "\nCNF:<guid>" (or "\0ACNF:") in the RDN value.
            $conflict = $false
            if ($zname -match '^(.*?)(?:\n|\\0A)CNF:') { $zname = $Matches[1]; $conflict = $true }
            $propValues = Get-LdapEntryValue -Entry $z -Name 'dnsProperty' -All -Binary
            $props = ConvertFrom-LdapDnsProperty -Values $(if ($null -ne $propValues) { [object[]]$propValues.ToArray() } else { @() })
            $kind = if ($zname -in @('RootDNSServers', '..TrustAnchors') -or $zname -like '..InProgress*') { 'System' }
            elseif ($props.ZoneType -eq 'Forwarder') { 'Conditional forwarder' }
            elseif ($props.ZoneType -eq 'Stub') { 'Stub' }
            elseif ($zname -match '\.(in-addr|ip6)\.arpa$') { 'Reverse' }
            else { 'Forward' }
            $typeCounts = @{}
            $recordCount = 0; $static = 0; $dynamic = 0; $staleDynamic = 0; $tombstoned = 0; $soaSerial = $null
            $scopes = @{}
            $records = [System.Collections.Generic.List[object]]::new()
            $zoneNodes = $nodesByZone[$z.DN.ToLowerInvariant()]
            if ($null -eq $zoneNodes) { $zoneNodes = @() }
            foreach ($n in $zoneNodes) {
                if ((V $n 'dNSTombstoned') -eq 'TRUE') { $tombstoned++; continue }
                $nodeName = V $n 'name'
                $scope = if ($n.DN -match ',CN=((?:\\.|[^,])*),CN=ZoneScopeContainer,') { $Matches[1] } else { $null }
                $values = Get-LdapEntryValue -Entry $n -Name 'dnsRecord' -All -Binary
                if ($null -eq $values) { continue }
                foreach ($raw in $values) {
                    $r = ConvertFrom-LdapDnsRecord -Bytes $raw
                    if ($null -eq $r -or $r.TypeId -eq 0) { continue }
                    $recordCount++
                    if ($scope) { $scopes[$scope] = 1 + [int]$scopes[$scope] }
                    $typeCounts[$r.Type] = 1 + [int]$typeCounts[$r.Type]
                    if ($r.Static) { $static++ } else {
                        $dynamic++
                        if ($r.Timestamp -lt $staleCutoff) { $staleDynamic++ }
                    }
                    if ($r.Type -eq 'SOA' -and -not $scope -and $r.Data -match 'serial=(\d+)') { $soaSerial = [int64]$Matches[1] }
                    if ($IncludeDnsRecords) {
                        $records.Add([pscustomobject]@{
                                Name      = $nodeName
                                Scope     = $scope
                                Type      = $r.Type
                                Data      = $r.Data
                                Ttl       = $r.Ttl
                                Static    = $r.Static
                                Timestamp = $r.Timestamp
                            })
                    }
                }
            }
            $zoneObj = [ordered]@{
                Name                   = $zname
                Partition              = $label
                Kind                   = $kind
                ReplicationConflict    = $conflict
                DuplicateOf            = @()
                ZoneType               = $props.ZoneType
                MasterServers          = @($props.MasterServers)
                DynamicUpdate          = $props.DynamicUpdate
                AgingEnabled           = $props.AgingEnabled
                NoRefreshIntervalHours = $props.NoRefreshIntervalHours
                RefreshIntervalHours   = $props.RefreshIntervalHours
                Nodes                  = @($zoneNodes).Count
                TombstonedNodes        = $tombstoned
                Records                = $recordCount
                StaticRecords          = $static
                DynamicRecords         = $dynamic
                StaleDynamicRecords    = $staleDynamic
                ZoneScopes             = [pscustomobject]$scopes
                RecordTypes            = [pscustomobject]$typeCounts
                SoaSerial              = $soaSerial
                Created                = ConvertFrom-LdapGeneralizedTime (V $z 'whenCreated')
                Changed                = ConvertFrom-LdapGeneralizedTime (V $z 'whenChanged')
            }
            if ($IncludeDnsRecords) { $zoneObj['RecordList'] = @($records | Sort-Object Name, Type) }
            $zones.Add([pscustomobject]$zoneObj)
        }
    }

    # Same zone name defined more than once (across partitions, or a conflict copy).
    foreach ($grp in ($zones | Where-Object Kind -NE 'System' | Group-Object { $_.Name.ToLowerInvariant() } | Where-Object Count -GT 1)) {
        foreach ($z in $grp.Group) {
            $z.DuplicateOf = @($grp.Group | Where-Object { -not [object]::ReferenceEquals($_, $z) } | ForEach-Object { "$($_.Partition): $($_.Kind)$(if ($_.ReplicationConflict) { ' (conflict copy)' })" })
        }
    }

    # ------------------------------------------------------------------ servers
    $dcComputerDns = @{}
    foreach ($s in $serverEntries) { $r = V $s 'serverReference'; if ($r) { $dcComputerDns[$r.ToLowerInvariant()] = SiteOf $s.DN } }
    $workstations = 0; $noOs = 0
    $osTotals = @{}
    $servers = [System.Collections.Generic.List[object]]::new()
    foreach ($c in $computerEntries) {
        $os = V $c 'operatingSystem'
        $uac = I $c 'userAccountControl'
        $isDc = (($uac -band 8192) -ne 0)
        $isRodc = (($uac -band 67108864) -ne 0)
        if (-not $os) { $noOs++ } else { $osTotals[$os] = 1 + [int]$osTotals[$os] }
        if (-not ($os -like '*Server*' -or $isDc -or $isRodc)) {
            if ($os) { $workstations++ }
            continue
        }
        $family = $null; $eos = $null
        foreach ($k in $OperatingSystemEndOfSupport.Keys) {
            if ("$os" -like "*$k*") { $family = $k; $eos = $OperatingSystemEndOfSupport[$k]; break }
        }
        $lastLogon = ConvertFrom-LdapFileTimeValue (V $c 'lastLogonTimestamp')
        $pwdSet = ConvertFrom-LdapFileTimeValue (V $c 'pwdLastSet')
        $parentDn = Get-LdapDnParent $c.DN
        $servers.Add([pscustomobject]@{
                Name                    = V $c 'name'
                DnsHostName             = V $c 'dNSHostName'
                OperatingSystem         = $os
                OperatingSystemVersion  = V $c 'operatingSystemVersion'
                OsFamily                = $(if ($family) { $family } elseif ($os) { $os } else { '(not recorded)' })
                EndOfSupport            = $eos
                DaysToEndOfSupport      = $(if ($eos) { [int][Math]::Floor(($eos.Date.AddDays(1) - $now).TotalDays) } else { $null })
                Supported               = $(if ($eos) { $now -lt $eos.Date.AddDays(1) } else { $null })
                Enabled                 = (($uac -band 2) -eq 0)
                IsDomainController      = ($isDc -or $isRodc)
                IsReadOnlyDC            = $isRodc
                Site                    = $dcComputerDns[$c.DN.ToLowerInvariant()]
                LastLogon               = $lastLogon
                Stale                   = ($null -eq $lastLogon -or $lastLogon -lt $staleCutoff)
                NeverLoggedOn           = ($null -eq $lastLogon)
                PasswordLastSet         = $pwdSet
                PasswordAgeDays         = $(if ($pwdSet) { [int]($now - $pwdSet).TotalDays } else { $null })
                UnconstrainedDelegation = ((($uac -band 524288) -ne 0) -and -not ($isDc -or $isRodc))
                ConstrainedDelegation   = (@(VA $c 'msDS-AllowedToDelegateTo').Count -gt 0)
                ProtocolTransition      = (($uac -band 16777216) -ne 0)
                LapsLegacy              = [bool](V $c 'ms-Mcs-AdmPwdExpirationTime')
                LapsWindows             = [bool](V $c 'msLAPS-PasswordExpirationTime')
                OrganizationalUnit      = $parentDn
                Created                 = ConvertFrom-LdapGeneralizedTime (V $c 'whenCreated')
            })
    }
    $enabledServers = @($servers | Where-Object Enabled)
    $lapsSchema = [pscustomobject]@{
        Legacy  = (@(Find-Entry -SearchBase $schemaNC -Filter '(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime)' -Attributes @('cn') -SearchScope $one -What 'legacy LAPS schema').Count -gt 0)
        Windows = (@(Find-Entry -SearchBase $schemaNC -Filter '(lDAPDisplayName=msLAPS-PasswordExpirationTime)' -Attributes @('cn') -SearchScope $one -What 'Windows LAPS schema').Count -gt 0)
    }
    $serverStats = [pscustomobject]@{
        Computers               = $computerEntries.Count
        Servers                 = $servers.Count
        EnabledServers          = $enabledServers.Count
        DisabledServers         = $servers.Count - $enabledServers.Count
        Workstations            = $workstations
        NoOperatingSystem       = $noOs
        Unsupported             = @($enabledServers | Where-Object { $_.Supported -eq $false }).Count
        EndOfSupportSoon        = @($enabledServers | Where-Object { $_.Supported -and $_.DaysToEndOfSupport -le $EndOfSupportSoonDays }).Count
        UnknownLifecycle        = @($enabledServers | Where-Object { $null -eq $_.Supported }).Count
        Stale                   = @($enabledServers | Where-Object Stale).Count
        NeverLoggedOn           = @($enabledServers | Where-Object NeverLoggedOn).Count
        UnconstrainedDelegation = @($enabledServers | Where-Object UnconstrainedDelegation).Count
        ConstrainedDelegation   = @($enabledServers | Where-Object ConstrainedDelegation).Count
        ProtocolTransition      = @($enabledServers | Where-Object ProtocolTransition).Count
        WithLaps                = @($enabledServers | Where-Object { $_.LapsLegacy -or $_.LapsWindows }).Count
        LapsSchema              = $lapsSchema
        ByOsFamily              = @($enabledServers | Group-Object OsFamily | Sort-Object Count -Descending | ForEach-Object {
                $first = $_.Group[0]
                [pscustomobject]@{ OsFamily = $_.Name; Count = $_.Count; EndOfSupport = $first.EndOfSupport; DaysToEndOfSupport = $first.DaysToEndOfSupport; Supported = $first.Supported }
            })
    }

    [pscustomobject]@{
        GeneratedAt            = $now
        Server                 = $(if ($root) { V $root 'dnsHostName' } else { $null })
        BaseDN                 = $BaseDN
        StaleDays              = $StaleDays
        EndOfSupportSoonDays   = $EndOfSupportSoonDays
        Forest                 = [pscustomobject]@{
            RootDomain               = $(if ($root) { V $root 'rootDomainNamingContext' } else { $null })
            ForestFunctionalLevel    = $(if ($root) { LevelName (V $root 'forestFunctionality') } else { $null })
            DomainFunctionalLevel    = $(if ($root) { LevelName (V $root 'domainFunctionality') } else { $null })
            DcFunctionalLevel        = $(if ($root) { LevelName (V $root 'domainControllerFunctionality') } else { $null })
            SchemaVersion            = $schemaVersion
            SchemaVersionLabel       = $(if ($null -ne $schemaVersion -and $schemaNames.ContainsKey($schemaVersion)) { "Windows Server $($schemaNames[$schemaVersion])" } else { $null })
            Domains                  = @($domains)
            UpnSuffixes              = @($(if ($partitions) { @(VA $partitions 'uPNSuffixes') }))
            NamingContexts           = @($namingContexts)
            CertificationAuthorities = $cas
        }
        FsmoRoles              = $fsmo
        Sites                  = $sites
        Subnets                = @($subnets)
        SiteLinks              = @($siteLinks)
        SiteLinkBridges        = $bridgeEntries.Count
        DomainControllers      = $domainControllers
        ReplicationConnections = $connections
        Trusts                 = $trusts
        TrustContainerReadable = ($systemChildren.Count -gt 0)
        DnsZones               = @($zones | Sort-Object Partition, Kind, Name)
        Servers                = @($servers | Sort-Object Name)
        ServerStatistics       = $serverStats
        Warnings               = @($warnings)
    }
}
