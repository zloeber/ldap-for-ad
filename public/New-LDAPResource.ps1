function New-LdapResource {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Container,

        [Parameter(Mandatory = $true)]
        [hashtable]$Attributes,

        [Parameter(Mandatory = $true)]
        [Novell.Directory.Ldap.LdapConnection]$Connection
    )

    # Check if the entry already exists in LDAP
    $Search = Invoke-LdapQuery -Filter "(objectClass=*)" -BaseDN "$($Container)" -Scope ([Novell.Directory.Ldap.LdapConnection]::ScopeBase) -Connection $Connection -Raw $true

    # Entry does not exist, add it
    if (-not $Search) {
        $AttributeSet = [Novell.Directory.Ldap.LdapAttributeSet]::new()

        # Create an attribute set from the hashtable
        foreach ($Key in $Attributes.Keys) {
            Write-Verbose "Adding attribute [ $($Key) ] with value [ $($Attributes[$Key]) ] to attribute set."
            if ($Attributes[$Key] -is [array]) {
                $Attrib = [string[]]$Attributes[$Key]
            }
            else {
                $Attrib = [string]$Attributes[$Key]
            }
            $AttributeSet.Add([Novell.Directory.Ldap.LdapAttribute]::new($Key, $Attrib)) | Out-Null
        }

        try {
            $LdapEntry = [Novell.Directory.Ldap.LdapEntry]::new($Container, $AttributeSet)
            Wait-LdapTask ($Connection.AddAsync($LdapEntry, [System.Threading.CancellationToken]::None))
            Write-Verbose "Added LDAP entry: $Container"
        }
        catch {
            throw $PSItem
        }
    }
    else {
        Write-Verbose "LDAP entry already exists: $Container"
    }
}