function ConvertTo-LdapByteArray {
    <#
    .SYNOPSIS
    Normalizes an LDAP binary value (byte[] or sbyte[]) to byte[].
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param([Parameter(Mandatory = $true)][AllowNull()][object]$Value)

    if ($null -eq $Value) { return , [byte[]]@() }
    if ($Value -is [byte[]]) { return , $Value }
    if ($Value -is [sbyte[]]) {
        $out = [byte[]]::new($Value.Length)
        [System.Buffer]::BlockCopy($Value, 0, $out, 0, $Value.Length)
        return , $out
    }
    return , [byte[]]@($Value | ForEach-Object { [byte]($_ -band 0xff) })
}

function Read-LdapDnsCountName {
    <#
    .SYNOPSIS
    Reads a DNS_COUNT_NAME structure (MS-DNSP 2.2.2.2.2) at an offset.
    Returns @{ Name; Next }.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][byte[]]$Bytes,
        [Parameter(Mandatory = $true)][int]$Offset
    )

    $labelCount = $Bytes[$Offset + 1]
    $p = $Offset + 2
    $labels = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $labelCount; $i++) {
        $len = $Bytes[$p]
        $p++
        $labels.Add([System.Text.Encoding]::UTF8.GetString($Bytes, $p, $len))
        $p += $len
    }
    # RawName is terminated by a zero-length label.
    @{ Name = (($labels -join '.') + '.'); Next = ($p + 1) }
}

function ConvertFrom-LdapDnsRecord {
    <#
    .SYNOPSIS
    Decodes one AD-integrated DNS dnsRecord attribute value (MS-DNSP 2.3.2.2).

    .DESCRIPTION
    Returns Type, TypeId, Ttl (seconds), Static (true when the record has no
    aging timestamp), Timestamp (UTC, dynamic records only) and a display Data
    string. Unknown types return their data as hex.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][byte[]]$Bytes)

    if ($Bytes.Length -lt 24) { return $null }

    $typeNames = @{
        0 = 'ZERO'; 1 = 'A'; 2 = 'NS'; 5 = 'CNAME'; 6 = 'SOA'; 12 = 'PTR'; 13 = 'HINFO'; 15 = 'MX'
        16 = 'TXT'; 28 = 'AAAA'; 33 = 'SRV'; 39 = 'DNAME'; 43 = 'DS'; 46 = 'RRSIG'; 47 = 'NSEC'; 48 = 'DNSKEY'
        50 = 'NSEC3'; 51 = 'NSEC3PARAM'; 65281 = 'WINS'; 65282 = 'WINSR'
    }

    $dataLength = [BitConverter]::ToUInt16($Bytes, 0)
    $typeId = [int][BitConverter]::ToUInt16($Bytes, 2)
    # TtlSeconds is big-endian; everything else in the header is little-endian.
    $ttl = ([int64]$Bytes[12] -shl 24) + ([int64]$Bytes[13] -shl 16) + ([int64]$Bytes[14] -shl 8) + [int64]$Bytes[15]
    $timestamp = [BitConverter]::ToUInt32($Bytes, 20)
    $o = 24

    $be16 = { param($b, $i) ([int]$b[$i] -shl 8) + [int]$b[$i + 1] }
    $be32 = { param($b, $i) ([int64]$b[$i] -shl 24) + ([int64]$b[$i + 1] -shl 16) + ([int64]$b[$i + 2] -shl 8) + [int64]$b[$i + 3] }

    $data = $null
    try {
        switch ($typeId) {
            0 { $data = 'tombstone' }
            1 { $data = ([System.Net.IPAddress]::new([byte[]]$Bytes[$o..($o + 3)])).ToString() }
            28 { $data = ([System.Net.IPAddress]::new([byte[]]$Bytes[$o..($o + 15)])).ToString() }
            { $_ -in 2, 5, 12, 39 } { $data = (Read-LdapDnsCountName -Bytes $Bytes -Offset $o).Name }
            15 { $data = '{0} {1}' -f (& $be16 $Bytes $o), (Read-LdapDnsCountName -Bytes $Bytes -Offset ($o + 2)).Name }
            33 {
                $data = '{0} {1} {2} {3}' -f (& $be16 $Bytes $o), (& $be16 $Bytes ($o + 2)), (& $be16 $Bytes ($o + 4)), (Read-LdapDnsCountName -Bytes $Bytes -Offset ($o + 6)).Name
            }
            6 {
                $primary = Read-LdapDnsCountName -Bytes $Bytes -Offset ($o + 20)
                $admin = Read-LdapDnsCountName -Bytes $Bytes -Offset $primary.Next
                $data = 'serial={0} refresh={1} retry={2} expire={3} minttl={4} primary={5} admin={6}' -f (& $be32 $Bytes $o), (& $be32 $Bytes ($o + 4)), (& $be32 $Bytes ($o + 8)), (& $be32 $Bytes ($o + 12)), (& $be32 $Bytes ($o + 16)), $primary.Name, $admin.Name
            }
            16 {
                $parts = [System.Collections.Generic.List[string]]::new()
                $p = $o
                while ($p -lt ($o + $dataLength)) {
                    $len = $Bytes[$p]
                    $parts.Add([System.Text.Encoding]::UTF8.GetString($Bytes, $p + 1, $len))
                    $p += 1 + $len
                }
                $data = ($parts | ForEach-Object { '"' + $_ + '"' }) -join ' '
            }
            default {
                $end = [Math]::Min($Bytes.Length, $o + $dataLength) - 1
                $data = if ($end -ge $o) { [System.BitConverter]::ToString($Bytes[$o..$end]).Replace('-', '').ToLowerInvariant() } else { '' }
            }
        }
    }
    catch {
        $data = '<undecodable>'
    }

    [pscustomobject]@{
        Type      = $(if ($typeNames.ContainsKey($typeId)) { $typeNames[$typeId] } else { "TYPE$typeId" })
        TypeId    = $typeId
        Ttl       = $ttl
        Static    = ($timestamp -eq 0)
        Timestamp = $(if ($timestamp -eq 0) { $null } else { [datetime]::SpecifyKind([datetime]'1601-01-01', 'Utc').AddHours($timestamp) })
        Data      = $data
    }
}

function ConvertFrom-LdapDnsProperty {
    <#
    .SYNOPSIS
    Decodes the dnsProperty values of a dnsZone (MS-DNSP 2.3.2.1) into zone settings.
    #>
    [CmdletBinding()]
    param([Parameter()][AllowEmptyCollection()][object[]]$Values = @())

    # A single value passed through @() arrives unrolled into bytes; re-wrap it.
    if ($Values.Count -and $Values[0] -is [byte]) { $Values = @(, [byte[]]$Values) }

    $settings = [ordered]@{
        ZoneType               = 'Unknown'
        DynamicUpdate          = 'Unknown'
        AgingEnabled           = $null
        NoRefreshIntervalHours = $null
        RefreshIntervalHours   = $null
        MasterServers          = @()
    }
    $masters = [System.Collections.Generic.List[string]]::new()
    foreach ($v in $Values) {
        $b = ConvertTo-LdapByteArray -Value $v
        if ($b.Length -lt 20) { continue }
        $len = [BitConverter]::ToUInt32($b, 0)
        $id = [BitConverter]::ToUInt32($b, 16)
        if ($len -eq 0 -or $b.Length -lt (20 + $len)) { continue }
        switch ($id) {
            0x01 {
                $settings.ZoneType = switch ([BitConverter]::ToUInt32($b, 20)) { 0 { 'Cache' } 1 { 'Primary' } 2 { 'Secondary' } 3 { 'Stub' } 4 { 'Forwarder' } default { "Unknown ($_)" } }
            }
            0x02 {
                $settings.DynamicUpdate = switch ($b[20]) { 0 { 'None' } 1 { 'Nonsecure and secure' } 2 { 'Secure only' } default { "Unknown ($($b[20]))" } }
            }
            0x10 { $settings.NoRefreshIntervalHours = [BitConverter]::ToUInt32($b, 20) }
            0x20 { $settings.RefreshIntervalHours = [BitConverter]::ToUInt32($b, 20) }
            0x40 { $settings.AgingEnabled = ([BitConverter]::ToUInt32($b, 20) -ne 0) }
            0x81 {
                # IP4_ARRAY: AddrCount, then IPv4 addresses in network byte order
                $count = [BitConverter]::ToUInt32($b, 20)
                for ($i = 0; $i -lt $count -and (24 + 4 * $i + 4) -le $b.Length; $i++) {
                    $masters.Add(([System.Net.IPAddress]::new([byte[]]$b[(24 + 4 * $i)..(24 + 4 * $i + 3)])).ToString())
                }
            }
            0x91 {
                # MASTER_SERVERS_DA (DNS_ADDR_ARRAY): 32-byte header (AddrCount at +4), then 64-byte DNS_ADDR entries (sockaddr first)
                $count = [BitConverter]::ToUInt32($b, 24)
                for ($i = 0; $i -lt $count; $i++) {
                    $e = 20 + 32 + 64 * $i
                    if ($e + 24 -gt $b.Length) { break }
                    $family = [BitConverter]::ToUInt16($b, $e)
                    if ($family -eq 2) { $masters.Add(([System.Net.IPAddress]::new([byte[]]$b[($e + 4)..($e + 7)])).ToString()) }
                    elseif ($family -eq 23) { $masters.Add(([System.Net.IPAddress]::new([byte[]]$b[($e + 8)..($e + 23)])).ToString()) }
                }
            }
        }
    }
    $settings.MasterServers = @($masters | Select-Object -Unique)
    [pscustomobject]$settings
}
