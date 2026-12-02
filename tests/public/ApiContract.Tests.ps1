BeforeDiscovery {
    $script:RepoRoot = Resolve-Path (Join-Path $PSScriptRoot '../..')
    $script:SourceFiles = @(
        Get-ChildItem -Path (Join-Path $script:RepoRoot 'public'), (Join-Path $script:RepoRoot 'private') -Filter '*.ps1' -File |
            ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } }
    )
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../ldap-for-ad.psd1') -Force
    $script:RepoRoot = Resolve-Path (Join-Path $PSScriptRoot '../..')
}

Describe 'Novell.Directory.Ldap API contract' {
    It 'loads the Novell LdapConnection type' {
        'Novell.Directory.Ldap.LdapConnection' -as [type] | Should -Not -BeNullOrEmpty
    }

    It 'LdapConnection exposes <Method>' -ForEach @(
        @{ Method = 'ConnectAsync' }
        @{ Method = 'BindAsync' }
        @{ Method = 'SearchAsync' }
        @{ Method = 'ModifyAsync' }
        @{ Method = 'AddAsync' }
        @{ Method = 'Disconnect' }
    ) {
        ([Novell.Directory.Ldap.LdapConnection].GetMethods() | Where-Object Name -EQ $Method) | Should -Not -BeNullOrEmpty
    }

    It 'exposes the call signatures used by the module' {
        $ct = [System.Threading.CancellationToken]
        $connection = [Novell.Directory.Ldap.LdapConnection]
        $connection.GetMethod('ConnectAsync', [type[]]@([string], [int], $ct)) | Should -Not -BeNullOrEmpty
        $connection.GetMethod('BindAsync', [type[]]@([string], [string], $ct)) | Should -Not -BeNullOrEmpty
        $connection.GetMethod('SearchAsync', [type[]]@([string], [int], [string], [string[]], [bool], $ct)) | Should -Not -BeNullOrEmpty
        $connection.GetMethod('ModifyAsync', [type[]]@([string], [Novell.Directory.Ldap.LdapModification], $ct)) | Should -Not -BeNullOrEmpty
        $connection.GetMethod('ModifyAsync', [type[]]@([string], [Novell.Directory.Ldap.LdapModification[]], $ct)) | Should -Not -BeNullOrEmpty
        $connection.GetMethod('AddAsync', [type[]]@([Novell.Directory.Ldap.LdapEntry], $ct)) | Should -Not -BeNullOrEmpty
        ([Novell.Directory.Ldap.SimplePagedResultsControlHandler].GetMethods() | Where-Object Name -EQ 'SearchWithSimplePagingAsync') | Should -Not -BeNullOrEmpty
        ([Novell.Directory.Ldap.LdapEntry].GetMethods() | Where-Object Name -EQ 'GetOrDefault') | Should -Not -BeNullOrEmpty
        [Novell.Directory.Ldap.LdapAttributeSet].GetMethod('Add', [type[]]@([Novell.Directory.Ldap.LdapAttribute])) | Should -Not -BeNullOrEmpty
    }

    It 'LdapConnection no longer has the 3.x synchronous member <Member>' -ForEach @(
        @{ Member = 'Connect' }
        @{ Member = 'Bind' }
        @{ Member = 'Search' }
        @{ Member = 'Modify' }
        @{ Member = 'Add' }
        @{ Member = 'Read' }
    ) {
        # Documents why the module must call the *Async members.
        ([Novell.Directory.Ldap.LdapConnection].GetMethods() | Where-Object Name -EQ $Member) | Should -BeNullOrEmpty
    }

    It '<Name> does not call a removed 3.x synchronous member' -ForEach $script:SourceFiles {
        $removed = '(?i)\.(Connect|Bind|Search|SearchWithSimplePaging|Read|Delete|Rename|Modify|getAttribute)\s*\('
        $removedAdd = '(?i)\$connection\.Add\s*\('
        $text = Get-Content -Path $Path -Raw
        $hits = @(
            [regex]::Matches($text, $removed) | ForEach-Object Value
            [regex]::Matches($text, $removedAdd) | ForEach-Object Value
        )
        $hits | Should -BeNullOrEmpty -Because '4.x LdapConnection is async-only; use *Async via Wait-LdapTask'
    }

    It 'every $Connection.<X>Async call in the module resolves to a real LdapConnection method' {
        $names = foreach ($file in Get-ChildItem (Join-Path $script:RepoRoot 'public'), (Join-Path $script:RepoRoot 'private') -Filter '*.ps1') {
            [regex]::Matches((Get-Content $file.FullName -Raw), '(?i)\$connection\.(\w+Async)\s*\(') | ForEach-Object { $_.Groups[1].Value }
        }
        $names | Should -Not -BeNullOrEmpty
        foreach ($name in ($names | Sort-Object -Unique)) {
            ([Novell.Directory.Ldap.LdapConnection].GetMethods() | Where-Object Name -EQ $name) | Should -Not -BeNullOrEmpty -Because $name
        }
    }
}
