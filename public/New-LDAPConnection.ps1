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
        $connection.Connect($Server, $Port)
    }
    catch {
        throw "Failed to connect to LDAP server '${Server}:$Port'. $($_.Exception.Message)"
    }

    if ($Credential) {
        try {
            $connection.Bind($Credential.UserName, $Credential.GetNetworkCredential().Password)
        }
        catch {
            throw "Failed to bind to LDAP server '$Server' as '$($Credential.UserName)'. $($_.Exception.Message)"
        }
    }
    else {
        try {
            $connection.Bind($null, $null)
        }
        catch {
            throw "Failed anonymous bind to LDAP server '$Server'. $($_.Exception.Message)"
        }
    }

    $connection
}