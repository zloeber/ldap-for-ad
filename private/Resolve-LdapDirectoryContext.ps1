function Resolve-LdapDirectoryContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [Novell.Directory.Ldap.LdapConnection]$Connection
    )

    $baseDn = $null

    try {
        $root = Invoke-LdapQuery -Connection $Connection -Filter '(objectClass=*)' -BaseDN '' -Scope ([Novell.Directory.Ldap.LdapConnection]::ScopeBase) -Attributes @('defaultNamingContext', 'namingContexts')
        if ($root) {
            $candidate = $root[0]
            if ($candidate.defaultNamingContext) {
                $baseDn = [string]$candidate.defaultNamingContext
            }
            elseif ($candidate.namingContexts) {
                if ($candidate.namingContexts -is [array]) {
                    $baseDn = [string]$candidate.namingContexts[0]
                }
                else {
                    $baseDn = [string]$candidate.namingContexts
                }
            }
        }
    }
    catch {
        Write-Verbose "Could not resolve rootDSE naming context: $($_.Exception.Message)"
    }

    $isActiveDirectory = $false
    if ($baseDn -and $baseDn -match '(?i)\bDC=') {
        $isActiveDirectory = $true
    }

    [pscustomobject]@{
        BaseDN               = $baseDn
        UserObjectClass      = if ($isActiveDirectory) { 'user' } else { 'inetOrgPerson' }
        UserObjectAttribute  = if ($isActiveDirectory) { 'sAMAccountName' } else { 'uid' }
        GroupObjectClass     = if ($isActiveDirectory) { 'group' } else { 'groupOfNames' }
        GroupObjectAttribute = 'cn'
    }
}
