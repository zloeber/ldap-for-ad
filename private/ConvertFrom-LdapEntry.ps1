function ConvertFrom-LdapEntry {
    <#
    .SYNOPSIS
    Converts a Novell LdapEntry into a PSObject.

    .DESCRIPTION
    Emits a 'dn' property plus one property per requested attribute. Multi-valued
    attributes become string arrays, single-valued attributes become strings, and
    attributes that are absent from the entry become $null. Any other error is
    thrown rather than swallowed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [Novell.Directory.Ldap.LdapEntry]$Entry,

        [Parameter()]
        [string[]]$Attributes = @()
    )

    if ($Attributes.Count -eq 0) {
        $Attributes = [string[]]@($Entry.GetAttributeSet().Keys)
    }

    $ldapdata = [ordered]@{ dn = $Entry.Dn }
    foreach ($attribute in $Attributes) {
        # GetOrDefault returns $null for an absent attribute; real failures still throw.
        $thisAttrib = $Entry.GetOrDefault($attribute, $null)
        if ($null -eq $thisAttrib) {
            $ldapdata[$attribute] = $null
        }
        elseif ($thisAttrib.StringValueArray.Count -gt 1) {
            $ldapdata[$thisAttrib.Name] = $thisAttrib.StringValueArray
        }
        else {
            $ldapdata[$thisAttrib.Name] = $thisAttrib.StringValue
        }
    }

    [pscustomobject]$ldapdata
}
