$paths = @(
    (Join-Path $PSScriptRoot '../ldap-for-ad.psm1')
) + (
    Get-ChildItem (Join-Path $PSScriptRoot '../public'),
    (Join-Path $PSScriptRoot '../private'),
    (Join-Path $PSScriptRoot '../scripts'),
    (Join-Path $PSScriptRoot '../tests') -Recurse -Filter *.ps1 |
        ForEach-Object FullName
)

$issues = foreach ($path in $paths) {
    Invoke-ScriptAnalyzer -Path $path -Severity Error
}

if ($issues.Count -gt 0) {
    $issues | Select-Object RuleName, Severity, ScriptName, Line, Message | Format-Table -AutoSize
    throw "Linting failed with $($issues.Count) error(s)."
}

Write-Host 'Linting passed (no ScriptAnalyzer errors).'

