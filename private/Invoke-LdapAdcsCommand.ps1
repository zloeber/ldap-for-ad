function Invoke-LdapAdcsCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$CommandName,

        [Parameter()]
        [object[]]$Arguments = @()
    )

    $module = Get-Module -Name ADCSAdministration -ListAvailable
    if (-not $module) {
        throw 'ADCSAdministration module is not installed on this host.'
    }

    if (-not (Get-Module -Name ADCSAdministration)) {
        Import-Module ADCSAdministration -ErrorAction Stop
    }

    $command = Get-Command -Name $CommandName -Module ADCSAdministration -ErrorAction SilentlyContinue
    if (-not $command) {
        throw "Command '$CommandName' was not found in ADCSAdministration."
    }

    & $CommandName @Arguments
}
