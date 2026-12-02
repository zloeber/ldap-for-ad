function Get-LdapAccount {
    [CmdletBinding()]
    param (
        [Parameter(ValueFromPipeline = $true)]
        [ValidateNotNullOrEmpty()]
        [String] $Name = "*",

        [Parameter()]
        [String[]] $Attributes = @(),
        
        [Parameter()]
        [bool] $Raw = $false,

        [Parameter()]
        [String] $UserAttribute = $null,

        [Parameter()]
        [String] $ObjectClass = $null,

        [Parameter()]
        [String] $BaseDN = $null,

        [Parameter(Mandatory = $true)]
        [Novell.Directory.Ldap.LdapConnection]$Connection
    )

    begin {
        $context = Resolve-LdapDirectoryContext -Connection $Connection
        if (-not $BaseDN) { $BaseDN = $context.BaseDN }
        if (-not $ObjectClass) { $ObjectClass = $context.UserObjectClass }
        if (-not $UserAttribute) { $UserAttribute = $context.UserObjectAttribute }
        if (-not $BaseDN) {
            throw 'BaseDN was not provided and could not be resolved from rootDSE.'
        }
        $Results = @()
    }
    process {
        $ldapFilter = "(&(objectClass=$($ObjectClass))($($UserAttribute)=$($Name)))"

        $ldapResults = Invoke-LdapQuery -Filter $ldapFilter -BaseDN $BaseDN -Attributes $Attributes -Connection $Connection -Raw $Raw
        if ($ldapResults) {
            $Results += $ldapResults
        }
    }
    end {
        return $Results
    }
}