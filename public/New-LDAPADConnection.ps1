function New-LdapADConnection {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Server,

        [Parameter()]
        [ValidateRange(1, 65535)]
        [int]$Port = 636,

        [Parameter(Mandatory = $true)]
        [PSCredential]$Credential,

        [Parameter()]
        [bool]$UseSsl = $true
    )

    New-LdapConnection -Server $Server -Port $Port -UseSsl $UseSsl -Credential $Credential
}
