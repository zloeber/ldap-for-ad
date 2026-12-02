function Get-LdapGroup {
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
        [string] $GroupAttribute = $null,

        [Parameter()]
        [string] $ObjectClass = $null,

        [Parameter()]
        [string] $BaseDN = $null,

        [Parameter(Mandatory = $true)]
        [Novell.Directory.Ldap.LdapConnection]$Connection
    )

    begin {
        $context = Resolve-LdapDirectoryContext -Connection $Connection
        if (-not $BaseDN) { $BaseDN = $context.BaseDN }
        if (-not $ObjectClass) { $ObjectClass = $context.GroupObjectClass }
        if (-not $GroupAttribute) { $GroupAttribute = $context.GroupObjectAttribute }
        if (-not $BaseDN) {
            throw 'BaseDN was not provided and could not be resolved from rootDSE.'
        }

        $Results = @()
    }
    process {
        $ldapFilter = "(&(objectClass=$($ObjectClass))($($GroupAttribute)=$($Name)))"

        $ldapResults = Invoke-LdapQuery -Filter $ldapFilter -BaseDN $BaseDN -Attributes $Attributes -Connection $Connection -Raw $Raw
        if ($ldapResults) {
            $Results += $ldapResults
        }
    }
    end {
        return $Results
    }
}