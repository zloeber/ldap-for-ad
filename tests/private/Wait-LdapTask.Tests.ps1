BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../ldap-for-ad.psd1') -Force
}

Describe 'Wait-LdapTask' {
    It 'emits nothing for a completed non-generic task' {
        InModuleScope 'ldap-for-ad' {
            $r = @(Wait-LdapTask ([System.Threading.Tasks.Task]::CompletedTask))
            $r.Count | Should -Be 0
        }
    }

    It 'returns the result only with -PassThru' {
        InModuleScope 'ldap-for-ad' {
            @(Wait-LdapTask ([System.Threading.Tasks.Task]::FromResult(42))).Count | Should -Be 0
            Wait-LdapTask -PassThru ([System.Threading.Tasks.Task]::FromResult(42)) | Should -Be 42
        }
    }

    It 'rethrows the original exception rather than an AggregateException' {
        InModuleScope 'ldap-for-ad' {
            $task = [System.Threading.Tasks.Task]::FromException([System.InvalidOperationException]::new('boom'))
            { Wait-LdapTask $task } | Should -Throw '*boom*'
            try { Wait-LdapTask $task } catch { $_.Exception.GetBaseException() | Should -BeOfType [System.InvalidOperationException] }
        }
    }
}
