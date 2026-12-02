function Invoke-LdapQuery {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [String]$Filter,

        [Parameter()]
        [String] $BaseDN = "",

        [Parameter()]
        [String[]] $Attributes = @(),

        [Parameter()]
        [String] $Scope = [Novell.Directory.Ldap.LdapConnection]::ScopeSub,

        [Parameter(Mandatory = $true)]
        [Novell.Directory.Ldap.LdapConnection] $Connection,

        [Parameter()]
        [bool] $Raw = $false,

        [Parameter()]
        [Int] $PageSize = 500
    )

    Write-Verbose "LDAP Filter: $Filter"
    Write-Verbose "BaseDN: $BaseDN"
    if ($Attributes.Count -eq 0) {
        $AttribFilter = $null
    }
    else {
        $AttribFilter = $Attributes
    }
    [Novell.Directory.Ldap.LdapSearchConstraints]$Cons = $Connection.SearchConstraints
    $Cons.ReferralFollowing = $true
    $Cons.MaxResults = 0
    $Connection.Constraints = $Cons
    
    try {
        $PagedResults = [Novell.Directory.Ldap.SimplePagedResultsControlHandler]::new($Connection)
        $SearchOptions = [Novell.Directory.Ldap.SearchOptions]::new($BaseDN, $Scope, $Filter, $AttribFilter, $false, $Cons)
        $Results = $PagedResults.SearchWithSimplePaging($SearchOptions, $PageSize)
    }
    catch {
        throw "LDAP query failed for filter '$Filter'. $($_.Exception.Message)"
    }

    $LDAPEntries = @()

    Write-Verbose "LDAP Results: $($Results.count)"
    if ($Results) {
        Write-Verbose "LDAP Entries Found: $($Results.Count)"
        $LDAPEntries += $Results
    }

    if ($Raw) {
        Write-Verbose "LDAP Results: $($LDAPEntries.count)"
        return $LDAPEntries
    }
    else {
        $FinalResults = @()
        if ($Attributes.Count -eq 0 -and $LDAPEntries.Count -gt 0) {
            $Attributes = [String[]]$LDAPEntries[0].getAttributeSet().Keys
        }
        foreach ($ldapEntry in $LDAPEntries) {
            $ldapdata = New-Object PSObject
            # Access the properties of each search result
            Add-Member -InputObject $ldapdata -MemberType:NoteProperty -Name 'dn' -Value $ldapEntry.DN
            foreach ($attribute in $Attributes) {
                try {
                    $thisAttrib = $ldapEntry.getAttribute($attribute)
                }
                catch {
                    $thisAttrib = $null
                }
                if ($null -eq $thisAttrib) {
                    Add-Member -InputObject $ldapdata -MemberType:NoteProperty -Name $attribute -Value $null
                } 
                elseif ($thisAttrib.StringValueArray.Count -gt 1) {
                    Add-Member -InputObject $ldapdata -MemberType:NoteProperty -Name $thisAttrib.Name -Value $thisAttrib.StringValueArray
                } 
                else {
                    Add-Member -InputObject $ldapdata -MemberType:NoteProperty -Name $thisAttrib.Name -Value $thisAttrib.StringValue
                }
            }
            $FinalResults += $ldapdata
        }
        Write-Verbose "LDAP Results: $($FinalResults.count)"
        return $FinalResults
    }
}