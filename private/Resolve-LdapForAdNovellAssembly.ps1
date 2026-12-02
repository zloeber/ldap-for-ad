function Get-LdapForAdRuntimeId {
    [CmdletBinding()]
    param()

    $os = if ($IsWindows) { 'win' } elseif ($IsLinux) { 'linux' } elseif ($IsMacOS) { 'osx' } else { 'any' }
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString().ToLowerInvariant()
    "$os-$arch"
}

function Get-LdapForAdSupportedRuntimeIds {
    [CmdletBinding()]
    param()

    @(
        'win-x64',
        'win-arm64',
        'linux-x64',
        'linux-arm64',
        'osx-x64',
        'osx-arm64'
    )
}

function Install-LdapForAdNovellAssembly {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ModulePath,

        [Parameter()]
        [string]$Version = 'latest',

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [string[]]$RuntimeIds = (Get-LdapForAdSupportedRuntimeIds)
    )

    $libRoot = Join-Path $ModulePath 'lib'
    if (-not (Test-Path $libRoot)) {
        New-Item -Path $libRoot -ItemType Directory -Force | Out-Null
    }

    $genericAssemblyPath = Join-Path $libRoot 'Novell.Directory.Ldap.NETStandard.dll'
    $runtimeAssemblyPaths = foreach ($runtimeId in $RuntimeIds) {
        $runtimeLib = Join-Path $libRoot $runtimeId
        if (-not (Test-Path $runtimeLib)) {
            New-Item -Path $runtimeLib -ItemType Directory -Force | Out-Null
        }
        Join-Path $runtimeLib 'Novell.Directory.Ldap.NETStandard.dll'
    }

    $allPresent = (Test-Path $genericAssemblyPath) -and (@($runtimeAssemblyPaths | Where-Object { Test-Path $_ }).Count -eq $runtimeAssemblyPaths.Count)
    if (-not $Force -and $allPresent) {
        return $genericAssemblyPath
    }

    $packageId = 'novell.directory.ldap.netstandard'
    if ($Version -eq 'latest') {
        $versionsUrl = "https://api.nuget.org/v3-flatcontainer/$packageId/index.json"
        $versionIndex = Invoke-RestMethod -Uri $versionsUrl -Method Get -ErrorAction Stop
        if (-not $versionIndex.versions -or $versionIndex.versions.Count -eq 0) {
            throw 'No versions returned from NuGet for Novell.Directory.Ldap.NETStandard.'
        }
        $Version = $versionIndex.versions[-1]
    }

    $downloadUrl = "https://api.nuget.org/v3-flatcontainer/$packageId/$Version/$packageId.$Version.nupkg"
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("ldap-for-ad-" + [guid]::NewGuid().ToString('N'))
    $null = New-Item -Path $tempRoot -ItemType Directory -Force
    $pkgPath = Join-Path $tempRoot 'package.nupkg'
    $extractPath = Join-Path $tempRoot 'expanded'

    try {
        Invoke-WebRequest -Uri $downloadUrl -OutFile $pkgPath -ErrorAction Stop
        Expand-Archive -Path $pkgPath -DestinationPath $extractPath -Force

        $candidate = Join-Path $extractPath 'lib/netstandard2.0/Novell.Directory.Ldap.NETStandard.dll'
        if (-not (Test-Path $candidate)) {
            throw "Could not locate Novell.Directory.Ldap.NETStandard.dll in package version $Version."
        }

        Copy-Item -Path $candidate -Destination $genericAssemblyPath -Force
        foreach ($runtimeAssemblyPath in $runtimeAssemblyPaths) {
            Copy-Item -Path $candidate -Destination $runtimeAssemblyPath -Force
        }
    }
    finally {
        if (Test-Path $tempRoot) {
            Remove-Item -Path $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $genericAssemblyPath
}

function Resolve-LdapForAdNovellAssemblyPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ModulePath,

        [Parameter()]
        [switch]$InstallIfMissing
    )

    $libRoot = Join-Path $ModulePath 'lib'
    $runtimeId = Get-LdapForAdRuntimeId
    $runtimeAssemblyPath = Join-Path (Join-Path $libRoot $runtimeId) 'Novell.Directory.Ldap.NETStandard.dll'
    $genericAssemblyPath = Join-Path $libRoot 'Novell.Directory.Ldap.NETStandard.dll'

    if (Test-Path $runtimeAssemblyPath) { return $runtimeAssemblyPath }
    if (Test-Path $genericAssemblyPath) { return $genericAssemblyPath }

    if ($InstallIfMissing) {
        return Install-LdapForAdNovellAssembly -ModulePath $ModulePath
    }

    throw "Novell.Directory.Ldap.NETStandard.dll was not found for runtime '$runtimeId'. Run Install-LdapForAdDependency to install baked runtime assemblies."
}
