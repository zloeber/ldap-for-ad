# ldap-for-ad

Lightweight PowerShell module for LDAP-focused Active Directory operations plus ADCS wrapper commands.

## Documentation (local pages site)

- Generated docs index: [docs/index.md](./docs/index.md)
- Cmdlet pages: [docs/cmdlets/](./docs/cmdlets/)

To regenerate docs:

```powershell
task docs
```

## Install locally as a PowerShell module

From this repository root:

```powershell
$moduleName = 'ldap-for-ad'
$target = Join-Path $HOME ".local/share/powershell/Modules/$moduleName"
New-Item -ItemType Directory -Path $target -Force | Out-Null
Copy-Item -Path ./* -Destination $target -Recurse -Force
Import-Module "$target/ldap-for-ad.psd1" -Force
Get-Command -Module ldap-for-ad
```

On Windows, use the standard user module path:

```powershell
$target = Join-Path $HOME "Documents/PowerShell/Modules/ldap-for-ad"
```

## Update/install Novell LDAP DLL for current architecture

The repo now bakes runtime-specific assemblies under [lib/](./lib/), and module import selects the best match for the running runtime (`win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `osx-x64`, `osx-arm64`) with fallback to the generic DLL.

To refresh baked assemblies to the latest package:

```powershell
Import-Module ./ldap-for-ad.psd1 -Force
Install-LdapForAdDependency -Version latest -Force
```

To refresh only selected runtime folders:

```powershell
Install-LdapForAdDependency -RuntimeIds @('linux-x64','win-x64') -Force
```
