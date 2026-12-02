function Update-LdapGroupMembers {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true)]
        [String] $Group,

        [Parameter(Mandatory = $true)]
        [String] $Account,

        [Parameter(Mandatory = $true)]
        [Novell.Directory.Ldap.LdapConnection] $Connection
    )

    if ($PSCmdlet.ShouldProcess($Account, "Get User DN")) {
        $UserDN = (Get-LdapAccount -Name $Account -Connection $Connection).dn
    }
    else {
        $UserDN = "Mock-User-DN"
    }

    $ldapAttribute = [Novell.Directory.Ldap.LdapAttribute]::new("member", $UserDN)
    $ldapModification = [Novell.Directory.Ldap.LdapModification]::new([Novell.Directory.Ldap.LdapModification]::ADD, $ldapAttribute)

        
    if ($PSCmdlet.ShouldProcess($Group, "Set Group Member")) {
        $GroupDN = (Get-LDAPGroup -Name $Group -Connection $Connection).dn
        if ($null -ne $GroupDN) {
            try {
                Wait-LdapTask ($Connection.ModifyAsync($GroupDN, $ldapModification, [System.Threading.CancellationToken]::None))
                Write-Verbose "Added user '$Account' to group '$Group'."
            }
            catch {
                if ($_.Exception.Message -like "*Entry Already Exists*") {
                    Write-Verbose "User '$Account' already exists in group '$Group'."
                }
                else {
                    throw $PSItem
                }
            }
        }
        else {
            throw "Group [ $($Group) ] does not exist"
        }
    }
}