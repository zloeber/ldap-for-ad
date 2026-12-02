$modulePath = Split-Path -Parent -Path $MyInvocation.MyCommand.Path

. (Join-Path $modulePath 'private/Resolve-LdapForAdNovellAssembly.ps1')

if (-not ('Novell.Directory.Ldap.LdapConnection' -as [type])) {
    $novellAssemblyPath = Resolve-LdapForAdNovellAssemblyPath -ModulePath $modulePath -InstallIfMissing
    Add-Type -Path $novellAssemblyPath
}

$public = @(
    Get-ChildItem -Path (Join-Path $PSScriptRoot 'public') -Filter '*.ps1' -ErrorAction SilentlyContinue
)
$private = @(
    Get-ChildItem -Path (Join-Path $PSScriptRoot 'private') -Filter '*.ps1' -ErrorAction SilentlyContinue
)

foreach ($import in @($private + $public)) {
    try {
        . $import.FullName
    }
    catch {
        Write-Error -Message "Failed to import function $($import.FullName): $PSItem"
    }
}

Export-ModuleMember -Function $public.BaseName
