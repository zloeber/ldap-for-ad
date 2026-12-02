param(
    [string]$OutputPath = (Join-Path $PSScriptRoot '../docs')
)

$moduleManifest = Join-Path $PSScriptRoot '../ldap-for-ad.psd1'
Import-Module $moduleManifest -Force

$docsRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$cmdletRoot = Join-Path $docsRoot 'cmdlets'

New-Item -Path $docsRoot -ItemType Directory -Force | Out-Null
New-Item -Path $cmdletRoot -ItemType Directory -Force | Out-Null

$commands = Get-Command -Module ldap-for-ad | Sort-Object Name

$index = @(
    '# ldap-for-ad docs'
    ''
    'Auto-generated command reference.'
    ''
    '## Cmdlets'
    ''
)

foreach ($command in $commands) {
    $name = $command.Name
    $help = Get-Help $name -ErrorAction SilentlyContinue
    $summary = if ($help.Synopsis) { $help.Synopsis.Trim() } else { 'No synopsis available.' }
    $index += "- [$name](./cmdlets/$name.md) - $summary"

    $parameterLines = @()
    foreach ($parameter in $command.Parameters.Values | Sort-Object Name) {
        $typeName = $parameter.ParameterType.Name
        $required = if ($parameter.Attributes.Mandatory -contains $true) { 'required' } else { 'optional' }
        $parameterLines += "- `-$($parameter.Name)` (`$typeName`) - $required"
    }

    $content = @(
        "# $name"
        ''
        "## Synopsis"
        ''
        $summary
        ''
        '## Parameters'
        ''
    )

    if ($parameterLines.Count -gt 0) {
        $content += $parameterLines
    }
    else {
        $content += '- None'
    }

    $content += @(
        ''
        '## Syntax'
        ''
        '```powershell'
        $command.Syntax
        '```'
        ''
    )

    Set-Content -Path (Join-Path $cmdletRoot "$name.md") -Value $content -Encoding UTF8
}

Set-Content -Path (Join-Path $docsRoot 'index.md') -Value $index -Encoding UTF8
