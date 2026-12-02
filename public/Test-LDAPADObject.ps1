function Test-LdapADObject {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateSet("group", "user")]
        [String] $Type,

        [Parameter(Mandatory = $true)]
        [String] $Name,

        [Parameter(Mandatory = $false)]
        [Switch] $BaseNameCheck,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [Novell.Directory.Ldap.LdapConnection] $Connection
    )

    switch ($Type) {
        group {
            if ($BaseNameCheck.IsPresent) {
                $check = Get-LdapGroup -Name "$($Name)*" -Connection $Connection -Raw $true
            }
            else {
                $check = Get-LdapGroup -Name $Name -Connection $Connection -Raw $true
            }
        }
        user {
            if ($BaseNameCheck.IsPresent) {
                $check = Get-LdapAccount -Name "$($Name)*" -Connection $Connection -Raw $true
            }
            else {
                $check = Get-LdapAccount -Name $Name -Connection $Connection -Raw $true
            }
        }
    }

    [bool]$check
}
