function Update-LdapResource {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Container,

        [Parameter(Mandatory = $true)]
        [hashtable]$Attributes,

        [Parameter(Mandatory = $true)]
        [Novell.Directory.Ldap.LdapConnection]$Connection
    )

    begin {
        $AttributeSet = @()
    }

    process { }

    end {
        $Search = Invoke-LdapQuery -Filter "(objectClass=*)" -BaseDN $Container -Scope ([Novell.Directory.Ldap.LdapConnection]::ScopeBase) -Connection $Connection -Raw $true
        if ($Search.Count -eq 0) {
            throw "LDAP entry [ $($Container) ] does not exist!"
        }
        else {
            Write-Verbose "LDAP entry [ $($Container) ] exists. Updating..."
            $CurrentAttributes = [string[]]$Search[0].getAttributeSet().Keys
            
            foreach ($Key in $Attributes.Keys) {
                if ($CurrentAttributes -contains $Key) {
                    Write-Verbose "LDAP entry [ $($Container) ] already has attribute [ $($Key) ]. Updating..."
                    $ldapModificationType = [Novell.Directory.Ldap.LdapModification]::REPLACE
                }
                else {
                    Write-Verbose "LDAP entry [ $($Container) ] does not have attribute [ $($Key) ]. Adding..."
                    $ldapModificationType = [Novell.Directory.Ldap.LdapModification]::ADD
                }

                Write-Verbose "Adding attribute [ $($Key) ] with value [ $($Attributes[$Key]) ] to update set."
                if ($Attributes[$Key] -is [array]) {
                    $Attrib = [string[]]$Attributes[$Key]
                }
                else {
                    $Attrib = [string]$Attributes[$Key]
                }
                $ldapAttribute = [Novell.Directory.Ldap.LdapAttribute]::new($Key, $Attrib)
                $ldapModification = [Novell.Directory.Ldap.LdapModification]::new($ldapModificationType, $ldapAttribute)
                $AttributeSet += $ldapModification
            }

            try {
                $mods = [Novell.Directory.Ldap.LdapModification[]]$AttributeSet
                Wait-LdapTask ($Connection.ModifyAsync($Container, $mods, [System.Threading.CancellationToken]::None))
                Write-Verbose "Successfully updated LDAP entry [ $($Container) ]"
            }
            catch {
                throw $PSItem
            }
        }
    }
}