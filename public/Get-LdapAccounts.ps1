function Get-LdapAccounts {
    [CmdletBinding()]
    param (
        [Parameter(ValueFromPipeline = $true)]
        [string[]] $Names,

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
        [Novell.Directory.Ldap.LdapConnection]$Connection,

        [Parameter()]
        [int]$batchSize = 500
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
        $LDAPUsers = @()
    }
    process {
        $LDAPUsers = $LDAPUsers + $Names
    }
    end {
        if (-not $LDAPUsers -or $LDAPUsers.Count -eq 0) {
            return @()
        }

        Write-Verbose "Searching for $($LDAPUsers.Count) users."
        $Results = @()
        
        $batches = [math]::Ceiling($LDAPUsers.Count / $batchSize)
        for ($i = 0; $i -lt $batches; $i++) {
            Write-Verbose "Processing batch $i of $batchSize."
            $start = $i * $batchSize
            $end = [math]::Min(($start + $batchSize), $LDAPUsers.Count)
            $batchNames = $LDAPUsers[$start..($end - 1)]
            
            $userFilter = ""
            foreach ($Name in $batchNames) {
                $userFilter += "($($UserAttribute)=$($Name))"
            }
            $ldapFilter = "(&(objectClass=$($ObjectClass))(|$($userFilter)))"
            
            $ldapResults = Invoke-LdapQuery -Filter $ldapFilter -BaseDN $BaseDN -Attributes $Attributes -Connection $Connection -Raw $Raw -PageSize $batchNames.Count
            if ($ldapResults) {
                $Results += $ldapResults
            }
        }
        
        return $Results
    }
}