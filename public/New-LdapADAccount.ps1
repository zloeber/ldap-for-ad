function New-LdapADAccount {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [String] $Account,

        [Parameter(Mandatory = $true)]
        [string]$ContainerDN,

        [Parameter()]
        [string]$GivenName = $Account,

        [Parameter()]
        [string]$Surname = $Account,

        [Parameter()]
        [string]$DisplayName = $Account,

        [Parameter()]
        [string]$Description = 'LDAP-managed account',

        [Parameter()]
        [string]$UserPrincipalName,

        [Parameter()]
        [hashtable]$AdditionalAttributes = @{},

        [Parameter(Mandatory = $true, ParameterSetName = "Connection")]
        [Novell.Directory.Ldap.LdapConnection] $Connection
    )

    process {
        $existing = Get-LdapAccount -Name $Account -Connection $Connection -Raw $true
        if ($existing) {
            throw "Account '$Account' already exists."
        }

        $dn = "CN=$Account,$ContainerDN"
        $attributes = @{
            objectClass       = @('top', 'person', 'organizationalPerson', 'user')
            cn                = $Account
            name              = $Account
            sAMAccountName    = $Account
            givenName         = $GivenName
            sn                = $Surname
            displayName       = $DisplayName
            description       = $Description
            distinguishedName = $dn
            accountExpires    = '0'
        }

        if ($UserPrincipalName) {
            $attributes.userPrincipalName = $UserPrincipalName
        }

        foreach ($k in $AdditionalAttributes.Keys) {
            $attributes[$k] = $AdditionalAttributes[$k]
        }

        if ($PSCmdlet.ShouldProcess($Account, 'Create AD account via LDAP')) {
            New-LdapResource -Container $dn -Attributes $attributes -Connection $Connection
            [pscustomobject]@{
                Account           = $Account
                DistinguishedName = $dn
            }
        }
    }
}
