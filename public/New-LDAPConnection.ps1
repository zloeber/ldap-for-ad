function New-LdapConnection {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Server,

        [Parameter()]
        [ValidateRange(1, 65535)]
        [int]$Port = 389,

        [Parameter()]
        [bool]$UseSsl = $false,

        [Parameter()]
        [PSCredential]$Credential
    )

    $connection = [Novell.Directory.Ldap.LdapConnection]::new()
    $connection.SecureSocketLayer = $UseSsl

    try {
        Wait-LdapTask ($connection.ConnectAsync($Server, $Port, [System.Threading.CancellationToken]::None))
    }
    catch {
        throw "Failed to connect to LDAP server '${Server}:$Port'. $($_.Exception.Message)"
    }

    if ($Credential) {
        try {
            Wait-LdapTask ($connection.BindAsync($Credential.UserName, $Credential.GetNetworkCredential().Password, [System.Threading.CancellationToken]::None))
        }
        catch {
            throw "Failed to bind to LDAP server '$Server' as '$($Credential.UserName)'. $($_.Exception.Message)"
        }
    }
    else {
        try {
            Wait-LdapTask ($connection.BindAsync($null, $null, [System.Threading.CancellationToken]::None))
        }
        catch {
            throw "Failed anonymous bind to LDAP server '$Server'. $($_.Exception.Message)"
        }
    }

    $connection
}