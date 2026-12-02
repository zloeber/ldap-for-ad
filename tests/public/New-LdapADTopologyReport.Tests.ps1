BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../ldap-for-ad.psd1') -Force
}

Describe 'DNS record decoding' {
    BeforeAll {
        InModuleScope 'ldap-for-ad' {
            # MS-DNSP 2.3.2.2 dnsRecord: header (TTL big-endian) + data
            function script:New-DnsRecordBytes([int]$Type, [byte[]]$Data, [uint32]$Ttl = 3600, [uint32]$Timestamp = 0) {
                $b = [System.Collections.Generic.List[byte]]::new()
                $b.AddRange([BitConverter]::GetBytes([uint16]$Data.Length))
                $b.AddRange([BitConverter]::GetBytes([uint16]$Type))
                $b.Add(5); $b.Add(0xF0); $b.AddRange([byte[]](0, 0))
                $b.AddRange([BitConverter]::GetBytes([uint32]1))
                $ttlBytes = [BitConverter]::GetBytes($Ttl); [array]::Reverse($ttlBytes); $b.AddRange($ttlBytes)
                $b.AddRange([byte[]](0, 0, 0, 0))
                $b.AddRange([BitConverter]::GetBytes($Timestamp))
                $b.AddRange($Data)
                , $b.ToArray()
            }
            # DNS_COUNT_NAME
            function script:New-CountName([string]$Name) {
                $labels = @($Name.TrimEnd('.').Split('.'))
                $raw = [System.Collections.Generic.List[byte]]::new()
                foreach ($l in $labels) { $raw.Add([byte]$l.Length); $raw.AddRange([System.Text.Encoding]::UTF8.GetBytes($l)) }
                $raw.Add(0)
                , ([byte[]](@([byte]$raw.Count, [byte]$labels.Count) + $raw.ToArray()))
            }
            function script:BE16([int]$v) { , [byte[]](((($v -shr 8) -band 0xff)), ($v -band 0xff)) }
            function script:BE32([int64]$v) { , [byte[]](((($v -shr 24) -band 0xff)), ((($v -shr 16) -band 0xff)), ((($v -shr 8) -band 0xff)), ($v -band 0xff)) }
        }
    }

    It 'decodes A records with a big-endian TTL and static timestamp' {
        InModuleScope 'ldap-for-ad' {
            $r = ConvertFrom-LdapDnsRecord -Bytes (New-DnsRecordBytes -Type 1 -Data ([byte[]](192, 0, 2, 10)) -Ttl 1200)
            $r.Type | Should -Be 'A'
            $r.Data | Should -Be '192.0.2.10'
            $r.Ttl | Should -Be 1200
            $r.Static | Should -BeTrue
            $r.Timestamp | Should -BeNullOrEmpty
        }
    }

    It 'decodes dynamic record timestamps as hours since 1601' {
        InModuleScope 'ldap-for-ad' {
            $hours = [uint32](([datetime]'2024-01-01T00:00:00Z').ToUniversalTime() - [datetime]'1601-01-01').TotalHours
            $r = ConvertFrom-LdapDnsRecord -Bytes (New-DnsRecordBytes -Type 1 -Data ([byte[]](192, 0, 2, 11)) -Timestamp $hours)
            $r.Static | Should -BeFalse
            $r.Timestamp.ToString('yyyy-MM-dd') | Should -Be '2024-01-01'
        }
    }

    It 'decodes AAAA, CNAME, NS, MX, SRV, TXT and SOA data' {
        InModuleScope 'ldap-for-ad' {
            $v6 = [System.Net.IPAddress]::Parse('2001:db8::1').GetAddressBytes()
            (ConvertFrom-LdapDnsRecord -Bytes (New-DnsRecordBytes 28 $v6)).Data | Should -Be '2001:db8::1'
            (ConvertFrom-LdapDnsRecord -Bytes (New-DnsRecordBytes 5 (New-CountName 'www.example.com'))).Data | Should -Be 'www.example.com.'
            (ConvertFrom-LdapDnsRecord -Bytes (New-DnsRecordBytes 2 (New-CountName 'dc1.example.com'))).Type | Should -Be 'NS'
            (ConvertFrom-LdapDnsRecord -Bytes (New-DnsRecordBytes 15 ([byte[]]((BE16 10) + (New-CountName 'mail.example.com'))))).Data | Should -Be '10 mail.example.com.'
            $srv = [byte[]]((BE16 0) + (BE16 100) + (BE16 389) + (New-CountName 'dc1.example.com'))
            (ConvertFrom-LdapDnsRecord -Bytes (New-DnsRecordBytes 33 $srv)).Data | Should -Be '0 100 389 dc1.example.com.'
            $txt = [byte[]](@([byte]5) + [System.Text.Encoding]::UTF8.GetBytes('hello'))
            (ConvertFrom-LdapDnsRecord -Bytes (New-DnsRecordBytes 16 $txt)).Data | Should -Be '"hello"'
            $soa = [byte[]]((BE32 2024010101) + (BE32 900) + (BE32 600) + (BE32 86400) + (BE32 3600) + (New-CountName 'dc1.example.com') + (New-CountName 'hostmaster.example.com'))
            (ConvertFrom-LdapDnsRecord -Bytes (New-DnsRecordBytes 6 $soa)).Data | Should -Match '^serial=2024010101 refresh=900 .* primary=dc1\.example\.com\. admin=hostmaster\.example\.com\.$'
        }
    }

    It 'returns hex for unknown types and null for truncated input' {
        InModuleScope 'ldap-for-ad' {
            (ConvertFrom-LdapDnsRecord -Bytes (New-DnsRecordBytes 99 ([byte[]](0xAB, 0xCD)))).Data | Should -Be 'abcd'
            ConvertFrom-LdapDnsRecord -Bytes ([byte[]](1, 2, 3)) | Should -BeNullOrEmpty
        }
    }

    It 'decodes zone type, dynamic update, aging and DNS_ADDR_ARRAY master servers from dnsProperty' {
        InModuleScope 'ldap-for-ad' {
            function New-Prop([uint32]$Id, [byte[]]$Data) {
                , ([byte[]]([BitConverter]::GetBytes([uint32]$Data.Length) + [byte[]](0, 0, 0, 0) + [BitConverter]::GetBytes([uint32]1) + [byte[]](0, 0, 0, 0) + [BitConverter]::GetBytes($Id) + $Data))
            }
            # DNS_ADDR_ARRAY: MaxCount, AddrCount, 24 reserved bytes, then 64-byte DNS_ADDR (sockaddr_in first)
            $arr = [System.Collections.Generic.List[byte]]::new()
            $arr.AddRange([BitConverter]::GetBytes([uint32]2)); $arr.AddRange([BitConverter]::GetBytes([uint32]2)); $arr.AddRange([byte[]]::new(24))
            foreach ($ip in '192.0.2.53', '198.51.100.53') {
                $e = [byte[]]::new(64); $e[0] = 2; $e[2] = 0; $e[3] = 53
                [System.Net.IPAddress]::Parse($ip).GetAddressBytes().CopyTo($e, 4)
                $arr.AddRange($e)
            }
            $values = [System.Collections.Generic.List[object]]::new()
            $values.Add((New-Prop 0x01 ([BitConverter]::GetBytes([uint32]4))))
            $values.Add((New-Prop 0x02 ([byte[]](2))))
            $values.Add((New-Prop 0x40 ([BitConverter]::GetBytes([uint32]1))))
            $values.Add((New-Prop 0x10 ([BitConverter]::GetBytes([uint32]168))))
            $values.Add((New-Prop 0x91 $arr.ToArray()))
            $p = ConvertFrom-LdapDnsProperty -Values $values.ToArray()
            (ConvertFrom-LdapDnsProperty -Values @(New-Prop 0x01 ([BitConverter]::GetBytes([uint32]3)))).ZoneType | Should -Be 'Stub'
            $p.ZoneType | Should -Be 'Forwarder'
            $p.DynamicUpdate | Should -Be 'Secure only'
            $p.AgingEnabled | Should -BeTrue
            $p.NoRefreshIntervalHours | Should -Be 168
            $p.MasterServers | Should -Be @('192.0.2.53', '198.51.100.53')
        }
    }
}

Describe 'New-LdapADTopologyReport' {
    BeforeAll {
        InModuleScope 'ldap-for-ad' {
            function script:New-Entry([string]$Dn, [hashtable]$Attributes) {
                $set = [Novell.Directory.Ldap.LdapAttributeSet]::new()
                foreach ($k in $Attributes.Keys) {
                    $v = $Attributes[$k]
                    if ($v -is [byte[]]) { $null = $set.Add([Novell.Directory.Ldap.LdapAttribute]::new($k, $v)) }
                    elseif ($v -is [System.Collections.IList] -and $v.Count -and $v[0] -is [byte[]]) {
                        $a = [Novell.Directory.Ldap.LdapAttribute]::new($k, [byte[]]$v[0])
                        for ($i = 1; $i -lt $v.Count; $i++) { $a.AddValue([byte[]]$v[$i]) }
                        $null = $set.Add($a)
                    }
                    else { $null = $set.Add([Novell.Directory.Ldap.LdapAttribute]::new($k, [string[]]@($v))) }
                }
                [Novell.Directory.Ldap.LdapEntry]::new($Dn, $set)
            }
            $script:Base = 'DC=example,DC=com'
            $script:Cfg = "CN=Configuration,$script:Base"
            $script:Sites = "CN=Sites,$script:Cfg"
            function script:Srv([string]$Site, [string]$Name) { "CN=$Name,CN=Servers,CN=$Site,$script:Sites" }
            function script:Ntds([string]$Site, [string]$Name) { "CN=NTDS Settings,$(Srv $Site $Name)" }
            $a = [byte[]](0x04, 0x00, 0x01, 0x00, 0x05, 0xF0, 0, 0, 1, 0, 0, 0, 0, 0, 0x0E, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 10)

            $script:Fixture = @{
                rootDSE   = New-Entry '' @{
                    defaultNamingContext = $script:Base; configurationNamingContext = $script:Cfg; schemaNamingContext = "CN=Schema,$script:Cfg"
                    rootDomainNamingContext = $script:Base; dnsHostName = 'dc1.example.com'; domainFunctionality = '7'; forestFunctionality = '7'; domainControllerFunctionality = '7'
                    namingContexts = @($script:Base, $script:Cfg, "CN=Schema,$script:Cfg", "DC=DomainDnsZones,$script:Base", "DC=ForestDnsZones,$script:Base")
                }
                schema    = New-Entry "CN=Schema,$script:Cfg" @{ objectVersion = '88'; fSMORoleOwner = (Ntds 'HQ' 'DC1') }
                parts     = New-Entry "CN=Partitions,$script:Cfg" @{ fSMORoleOwner = (Ntds 'HQ' 'DC1'); uPNSuffixes = 'example.org' }
                domain    = New-Entry $script:Base @{ fSMORoleOwner = (Ntds 'HQ' 'DC1') }
                rid       = New-Entry "CN=RID Manager`$,CN=System,$script:Base" @{ fSMORoleOwner = (Ntds 'HQ' 'DC1') }
                infra     = New-Entry "CN=Infrastructure,$script:Base" @{ fSMORoleOwner = (Ntds 'Branch1' 'DC2') }
                infraDdz  = New-Entry "CN=Infrastructure,DC=DomainDnsZones,$script:Base" @{ fSMORoleOwner = (Ntds 'HQ' 'DC1') }
                infraFdz  = New-Entry "CN=Infrastructure,DC=ForestDnsZones,$script:Base" @{ fSMORoleOwner = "CN=NTDS Settings\0ADEL:0f0e,CN=OLDDC,CN=Servers,CN=HQ,$script:Sites" }
                crossRefs = @(New-Entry "CN=EXAMPLE,CN=Partitions,$script:Cfg" @{ dnsRoot = 'example.com'; nETBIOSName = 'EXAMPLE'; nCName = $script:Base })
                sites     = @('HQ', 'Branch1', 'Branch2', 'Branch3', 'Empty') | ForEach-Object { New-Entry "CN=$_,$script:Sites" @{ cn = $_ } }
                subnets   = @(
                    New-Entry "CN=192.0.2.0/24,CN=Subnets,$script:Sites" @{ cn = '192.0.2.0/24'; siteObject = "CN=HQ,$script:Sites" }
                    New-Entry "CN=198.51.100.0/24,CN=Subnets,$script:Sites" @{ cn = '198.51.100.0/24' }
                )
                links     = @(
                    New-Entry "CN=HQ-B1,CN=IP,CN=Inter-Site Transports,$script:Sites" @{ cn = 'HQ-B1'; cost = '100'; replInterval = '15'; options = '1'; siteList = @("CN=HQ,$script:Sites", "CN=Branch1,$script:Sites") }
                    New-Entry "CN=HQ-B2,CN=IP,CN=Inter-Site Transports,$script:Sites" @{ cn = 'HQ-B2'; cost = '200'; siteList = @("CN=HQ,$script:Sites", "CN=Branch2,$script:Sites") }
                    New-Entry "CN=HQ-B3,CN=IP,CN=Inter-Site Transports,$script:Sites" @{ cn = 'HQ-B3'; siteList = @("CN=HQ,$script:Sites", "CN=Branch3,$script:Sites") }
                )
                servers   = @(
                    New-Entry (Srv 'HQ' 'DC1') @{ cn = 'DC1'; dNSHostName = 'dc1.example.com'; serverReference = "CN=DC1,OU=Domain Controllers,$script:Base" }
                    New-Entry (Srv 'Branch1' 'DC2') @{ cn = 'DC2'; dNSHostName = 'dc2.example.com'; serverReference = "CN=DC2,OU=Domain Controllers,$script:Base" }
                    New-Entry (Srv 'Branch2' 'GHOST') @{ cn = 'GHOST' }
                )
                dsas      = @(
                    New-Entry (Ntds 'HQ' 'DC1') @{ options = '1' }
                    New-Entry (Ntds 'Branch1' 'DC2') @{ options = '0'; 'msDS-isRODC' = 'TRUE' }
                )
                conns     = @(
                    New-Entry "CN=c1,$(Ntds 'HQ' 'DC1')" @{ fromServer = (Ntds 'Branch1' 'DC2'); options = '1' }
                    New-Entry "CN=c2,$(Ntds 'Branch1' 'DC2')" @{ fromServer = (Ntds 'HQ' 'DC1'); options = '0'; enabledConnection = 'FALSE' }
                )
                trusts    = @(New-Entry "CN=partner.example.net,CN=System,$script:Base" @{ trustPartner = 'partner.example.net'; flatName = 'PARTNER'; trustDirection = '3'; trustType = '2'; trustAttributes = '0' })
                system    = @(New-Entry "CN=AdminSDHolder,CN=System,$script:Base" @{ cn = 'AdminSDHolder' })
                zonesDdz  = @(
                    New-Entry "DC=example.com,CN=MicrosoftDNS,DC=DomainDnsZones,$script:Base" @{ name = 'example.com' }
                    New-Entry "DC=2.0.192.in-addr.arpa\0ACNF:1234,CN=MicrosoftDNS,DC=DomainDnsZones,$script:Base" @{ name = "2.0.192.in-addr.arpa`nCNF:1234" }
                )
                zonesFdz  = @(New-Entry "DC=example.com,CN=MicrosoftDNS,DC=ForestDnsZones,$script:Base" @{ name = 'example.com' })
                nodesDdz  = @(
                    New-Entry "DC=www,DC=example.com,CN=MicrosoftDNS,DC=DomainDnsZones,$script:Base" @{ name = 'www'; dnsRecord = $a }
                    New-Entry "DC=www,CN=SiteB,CN=ZoneScopeContainer,DC=example.com,CN=MicrosoftDNS,DC=DomainDnsZones,$script:Base" @{ name = 'www'; dnsRecord = $a }
                )
                computers = @(
                    New-Entry "CN=DC1,OU=Domain Controllers,$script:Base" @{ name = 'DC1'; operatingSystem = 'Windows Server 2022 Standard'; userAccountControl = '532480'; lastLogonTimestamp = ([datetime]::UtcNow.AddDays(-1).ToFileTimeUtc().ToString()) }
                    New-Entry "CN=DC2,OU=Domain Controllers,$script:Base" @{ name = 'DC2'; operatingSystem = 'Windows Server 2019 Standard'; userAccountControl = '83890176' }
                    New-Entry "CN=OLD1,OU=Servers,$script:Base" @{ name = 'OLD1'; operatingSystem = 'Windows Server 2012 R2 Standard'; userAccountControl = '528384'; lastLogonTimestamp = ([datetime]::UtcNow.AddDays(-400).ToFileTimeUtc().ToString()) }
                    New-Entry "CN=WS1,OU=Workstations,$script:Base" @{ name = 'WS1'; operatingSystem = 'Windows 11 Enterprise'; userAccountControl = '4096' }
                )
            }
        }
    }

    BeforeEach {
        InModuleScope 'ldap-for-ad' {
            Mock Invoke-LdapQuery {
                $f = $script:Fixture
                switch -Regex ($BaseDN) {
                    '^$' { return $f.rootDSE }
                    '^CN=Schema,' { if ($Filter -like '*lDAPDisplayName*') { return @() } return $f.schema }
                    '^CN=Partitions,' { if ($Filter -like '*crossRef*') { return $f.crossRefs } return $f.parts }
                    '^CN=Subnets,' { return $f.subnets }
                    '^CN=Inter-Site Transports,' { if ($Filter -like '*siteLinkBridge*') { return @() } return $f.links }
                    '^CN=Sites,' {
                        if ($Filter -eq '(objectClass=site)') { return $f.sites }
                        if ($Filter -eq '(objectClass=server)') { return $f.servers }
                        if ($Filter -eq '(objectClass=nTDSDSA)') { return $f.dsas }
                        if ($Filter -eq '(objectClass=nTDSConnection)') { return $f.conns }
                        return @()
                    }
                    '^CN=RID Manager' { return $f.rid }
                    '^CN=Infrastructure,DC=DomainDnsZones' { return $f.infraDdz }
                    '^CN=Infrastructure,DC=ForestDnsZones' { return $f.infraFdz }
                    '^CN=Infrastructure,' { return $f.infra }
                    '^CN=System,' { if ($Filter -like '*trustedDomain*') { return $f.trusts } return $f.system }
                    '^CN=Enrollment Services' { return @() }
                    '^CN=MicrosoftDNS,DC=DomainDnsZones' { if ($Filter -like '*dnsZone*') { return $f.zonesDdz } return $f.nodesDdz }
                    '^CN=MicrosoftDNS,DC=ForestDnsZones' { if ($Filter -like '*dnsZone*') { return $f.zonesFdz } return @() }
                    '^CN=MicrosoftDNS,CN=System' { return @() }
                    '^DC=example,DC=com$' {
                        if ($Filter -like '*computer*') { return $f.computers }
                        return $f.domain
                    }
                }
                @()
            }
            $script:Conn = [Novell.Directory.Ldap.LdapConnection]::new()
            $script:Topo = New-LdapADTopologyReport -Connection $script:Conn -IncludeDnsRecords
        }
    }

    It 'maps every FSMO role to its owner server and site' {
        InModuleScope 'ldap-for-ad' {
            $f = $script:Topo.FsmoRoles
            $f.Count | Should -Be 7
            foreach ($role in 'Schema master', 'Domain naming master', 'PDC emulator', 'RID master') {
                $r = $f | Where-Object Role -EQ $role
                $r.Server | Should -Be 'DC1'
                $r.Site | Should -Be 'HQ'
                $r.DnsHostName | Should -Be 'dc1.example.com'
                $r.Orphaned | Should -BeFalse
            }
            ($f | Where-Object Role -EQ 'Infrastructure master').Site | Should -Be 'Branch1'
            ($f | Where-Object Role -EQ 'Infrastructure master (DomainDnsZones)').Server | Should -Be 'DC1'
        }
    }

    It 'flags an FSMO owner that points at a deleted DSA as orphaned' {
        InModuleScope 'ldap-for-ad' {
            $r = $script:Topo.FsmoRoles | Where-Object Role -EQ 'Infrastructure master (ForestDnsZones)'
            $r.Orphaned | Should -BeTrue
            $r.Server | Should -Be 'OLDDC'
        }
    }

    It 'lists FSMO roles on the owning domain controller' {
        InModuleScope 'ldap-for-ad' {
            $dc1 = $script:Topo.DomainControllers | Where-Object Name -EQ 'DC1'
            $dc1.FsmoRoles | Should -Contain 'PDC emulator'
            $dc1.FsmoRoles.Count | Should -Be 5
            $dc1.IsGlobalCatalog | Should -BeTrue
            ($script:Topo.DomainControllers | Where-Object Name -EQ 'DC2').IsReadOnly | Should -BeTrue
            ($script:Topo.DomainControllers | Where-Object Name -EQ 'GHOST').HasNtdsSettings | Should -BeFalse
            ($script:Topo.Sites | Where-Object Name -EQ 'Branch2').DomainControllers.Count | Should -Be 0
        }
    }

    It 'builds sites, subnets, links and replication connections' {
        InModuleScope 'ldap-for-ad' {
            $t = $script:Topo
            $t.Sites.Count | Should -Be 5
            ($t.Sites | Where-Object Name -EQ 'HQ').SiteLinks.Count | Should -Be 3
            ($t.Sites | Where-Object Name -EQ 'Empty').SiteLinks.Count | Should -Be 0
            ($t.Subnets | Where-Object { -not $_.Site }).Count | Should -Be 1
            $l = $t.SiteLinks | Where-Object Name -EQ 'HQ-B1'
            $l.ChangeNotification | Should -BeTrue
            $l.ReplIntervalMinutes | Should -Be 15
            ($t.SiteLinks | Where-Object Name -EQ 'HQ-B3').Cost | Should -Be 100
            $t.ReplicationConnections.Count | Should -Be 2
            ($t.ReplicationConnections | Where-Object To -EQ 'DC2').Enabled | Should -BeFalse
            ($t.ReplicationConnections | Where-Object To -EQ 'DC1').FromSite | Should -Be 'Branch1'
        }
    }

    It 'decodes trusts' {
        InModuleScope 'ldap-for-ad' {
            $t = $script:Topo.Trusts[0]
            $t.Direction | Should -Be 'Bidirectional'
            $t.Type | Should -Be 'Uplevel (Active Directory)'
            $script:Topo.TrustContainerReadable | Should -BeTrue
        }
    }

    It 'counts DNS records including zone scopes and detects conflict and duplicate zones' {
        InModuleScope 'ldap-for-ad' {
            $z = $script:Topo.DnsZones | Where-Object { $_.Name -eq 'example.com' -and $_.Partition -eq 'DomainDnsZones' }
            $z.Records | Should -Be 2
            $z.RecordTypes.A | Should -Be 2
            $z.ZoneScopes.SiteB | Should -Be 1
            $z.DuplicateOf | Should -Be @('ForestDnsZones: Forward')
            $cnf = $script:Topo.DnsZones | Where-Object ReplicationConflict
            $cnf.Name | Should -Be '2.0.192.in-addr.arpa'
            $cnf.Kind | Should -Be 'Reverse'
            ($z.RecordList | Where-Object Scope -EQ 'SiteB').Data | Should -Be '192.0.2.10'
        }
    }

    It 'classifies servers by lifecycle and excludes workstations' {
        InModuleScope 'ldap-for-ad' {
            $s = $script:Topo.ServerStatistics
            $s.Servers | Should -Be 3
            $s.Workstations | Should -Be 1
            $s.Unsupported | Should -Be 1
            $s.UnconstrainedDelegation | Should -Be 1
            ($script:Topo.Servers | Where-Object Name -EQ 'DC1').UnconstrainedDelegation | Should -BeFalse
            ($script:Topo.Servers | Where-Object Name -EQ 'OLD1').OsFamily | Should -Be 'Windows Server 2012'
            ($script:Topo.Servers | Where-Object Name -EQ 'OLD1').Stale | Should -BeTrue
            ($script:Topo.Servers | Where-Object Name -EQ 'DC2').IsReadOnlyDC | Should -BeTrue
            $s.LapsSchema.Legacy | Should -BeFalse
        }
    }

    It 'renders HTML with the FSMO map, diagram, findings and encoded values' {
        InModuleScope 'ldap-for-ad' {
            $html = $script:Topo | ConvertTo-LdapADTopologyReportHtml -Title 'Test <topology>'
            $html | Should -Match '<title>Test &lt;topology&gt;</title>'
            $html | Should -Match "<svg class='topo'"
            $html | Should -Match 'FSMO: SM DNM PDC RID IM-D'
            $html | Should -Match 'orphaned'
            $html | Should -Match 'replication-conflict \(CNF\)'
            $html | Should -Match 'stored in more than one directory partition'
            $html | Should -Match 'belong to no site link'
            $html | Should -Match 'replication connection\(s\) are disabled'
            $html | Should -Match 'Branch2, Branch3, Empty'
            $html | Should -Match 'SID filtering off'
            $html | Should -Not -Match '<script>alert'
        }
    }

    It 'survives a JSON round trip before rendering' {
        InModuleScope 'ldap-for-ad' {
            $copy = $script:Topo | ConvertTo-Json -Depth 8 | ConvertFrom-Json
            { $copy | ConvertTo-LdapADTopologyReportHtml } | Should -Not -Throw
        }
    }
}
