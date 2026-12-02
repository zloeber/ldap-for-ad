function Get-LdapEntryValue {
    <#
    .SYNOPSIS
    Reads one attribute from a raw Novell LdapEntry.

    .DESCRIPTION
    Returns $null when the attribute is absent. -All returns every value as an
    array; -Binary returns byte[] (or a list of byte[] with -All).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object]$Entry,
        [Parameter(Mandatory = $true)][string]$Name,
        [switch]$All,
        [switch]$Binary
    )

    # GetOrDefault returns $null for an absent attribute (case-insensitive name match).
    $attr = $Entry.GetOrDefault($Name, $null)
    if ($null -eq $attr) { return $null }

    if ($Binary) {
        $list = [System.Collections.Generic.List[byte[]]]::new()
        foreach ($v in $attr.ByteValueArray) { $list.Add((ConvertTo-LdapByteArray -Value $v)) }
        if ($All) { return , $list }
        if ($list.Count -gt 0) { return , $list[0] }
        return $null
    }
    if ($All) { return , [string[]]@($attr.StringValueArray) }
    return $attr.StringValue
}

function ConvertFrom-LdapFileTimeValue {
    <#
    .SYNOPSIS
    Converts an AD FILETIME attribute (lastLogonTimestamp, pwdLastSet, ...) to a UTC DateTime, or $null when unset.
    #>
    [CmdletBinding()]
    param([Parameter()][AllowNull()][object]$Value)

    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    $num = [int64]0
    if (-not [int64]::TryParse("$Value", [ref]$num)) { return $null }
    if ($num -le 0 -or $num -eq [int64]::MaxValue) { return $null }
    try { return [datetime]::FromFileTimeUtc($num) } catch { return $null }
}

function ConvertFrom-LdapGeneralizedTime {
    <#
    .SYNOPSIS
    Converts an LDAP GeneralizedTime string (whenCreated, whenChanged) to a UTC DateTime.
    #>
    [CmdletBinding()]
    param([Parameter()][AllowNull()][string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $parsed = [datetime]::MinValue
    if ([datetime]::TryParseExact($Value.Substring(0, [Math]::Min(14, $Value.Length)), 'yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal', [ref]$parsed)) {
        return $parsed
    }
    return $null
}

function Get-LdapDnParent {
    <#
    .SYNOPSIS
    Returns the parent DN (everything after the first unescaped comma).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$DistinguishedName)

    if ($DistinguishedName -match '^(?:\\.|[^,])*,(.*)$') { return $Matches[1] }
    return ''
}

function Get-LdapDnLeafValue {
    <#
    .SYNOPSIS
    Returns the value of the first RDN (CN=dc01,... -> dc01).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$DistinguishedName)

    if ($DistinguishedName -match '^[^=]+=((?:\\.|[^,])*)') { return ($Matches[1] -replace '\\(.)', '$1') }
    return $DistinguishedName
}
