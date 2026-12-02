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
    
    $Token = [System.Threading.CancellationToken]::None
    $LDAPEntries = @()

    try {
        if ([int]$Scope -eq [Novell.Directory.Ldap.LdapConnection]::ScopeBase) {
            # Active Directory rejects the paged-results control on a base search
            # (notably the rootDSE), so use a plain search for base scope.
            $SearchResults = Wait-LdapTask -PassThru ($Connection.SearchAsync($BaseDN, [int]$Scope, $Filter, $AttribFilter, $false, $Token))
            while (Wait-LdapTask -PassThru ($SearchResults.HasMoreAsync($Token))) {
                $LDAPEntries += Wait-LdapTask -PassThru ($SearchResults.NextAsync($Token))
            }
        }
        else {
            $PagedResults = [Novell.Directory.Ldap.SimplePagedResultsControlHandler]::new($Connection)
            $SearchOptions = [Novell.Directory.Ldap.SearchOptions]::new($BaseDN, [int]$Scope, $Filter, $AttribFilter, $false, $Cons)
            $Results = Wait-LdapTask -PassThru ($PagedResults.SearchWithSimplePagingAsync($SearchOptions, $PageSize, $Token))
            if ($Results) {
                $LDAPEntries += $Results
            }
        }
    }
    catch {
        throw "LDAP query failed for filter '$Filter'. $($_.Exception.Message)"
    }

    Write-Verbose "LDAP Entries Found: $($LDAPEntries.Count)"

    if ($Raw) {
        Write-Verbose "LDAP Results: $($LDAPEntries.count)"
        return $LDAPEntries
    }
    else {
        if ($Attributes.Count -eq 0 -and $LDAPEntries.Count -gt 0) {
            $Attributes = [String[]]@($LDAPEntries[0].GetAttributeSet().Keys)
        }
        $FinalResults = @(foreach ($ldapEntry in $LDAPEntries) {
                ConvertFrom-LdapEntry -Entry $ldapEntry -Attributes $Attributes
            })
        Write-Verbose "LDAP Results: $($FinalResults.count)"
        return $FinalResults
    }
}