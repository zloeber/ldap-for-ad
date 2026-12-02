function Install-LdapForAdDependency {
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$Version = 'latest',

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [string[]]$RuntimeIds = (Get-LdapForAdSupportedRuntimeIds)
    )

    $modulePath = Split-Path -Parent -Path $PSScriptRoot
    Install-LdapForAdNovellAssembly -ModulePath $modulePath -Version $Version -Force:$Force -RuntimeIds $RuntimeIds
}
