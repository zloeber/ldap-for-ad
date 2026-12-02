$paths = @(
    (Join-Path $PSScriptRoot '../ldap-for-ad.psm1')
) + (
    Get-ChildItem (Join-Path $PSScriptRoot '../public'),
    (Join-Path $PSScriptRoot '../private'),
    (Join-Path $PSScriptRoot '../scripts'),
    (Join-Path $PSScriptRoot '../tests') -Recurse -Filter *.ps1 |
        ForEach-Object FullName
)

$unformatted = @()
foreach ($path in $paths) {
    $current = Get-Content -Path $path -Raw
    $formatted = Invoke-Formatter -ScriptDefinition $current

    $normalizedCurrent = $current -replace "`r`n", "`n"
    $normalizedFormatted = $formatted -replace "`r`n", "`n"

    if ($normalizedCurrent -ne $normalizedFormatted) {
        $unformatted += $path
    }
}

if ($unformatted.Count -gt 0) {
    Write-Host 'Formatting check failed. Run formatting and commit changes for:'
    $unformatted | ForEach-Object { Write-Host " - $_" }
    throw "Formatting check failed for $($unformatted.Count) file(s)."
}

Write-Host 'Formatting check passed.'

