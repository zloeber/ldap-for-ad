BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../ldap-for-ad.psd1') -Force
}

Describe 'Escape-LdapFilterValue' {
    It 'escapes <Name>' -ForEach @(
        @{ Name = 'NUL'; In = "a$([char]0)b"; Expected = 'a\00b' }
        @{ Name = 'asterisk'; In = 'a*b'; Expected = 'a\2ab' }
        @{ Name = 'open paren'; In = 'a(b'; Expected = 'a\28b' }
        @{ Name = 'close paren'; In = 'a)b'; Expected = 'a\29b' }
        @{ Name = 'backslash'; In = 'a\b'; Expected = 'a\5cb' }
        @{ Name = 'a mix'; In = '(a*)\'; Expected = '\28a\2a\29\5c' }
    ) {
        InModuleScope 'ldap-for-ad' -Parameters @{ In = $In; Expected = $Expected } {
            Escape-LdapFilterValue -Value $In | Should -BeExactly $Expected
        }
    }

    It 'leaves ordinary text and DN separators alone' {
        InModuleScope 'ldap-for-ad' {
            Escape-LdapFilterValue -Value 'CN=Jane Doe,OU=Users,DC=example,DC=com' | Should -BeExactly 'CN=Jane Doe,OU=Users,DC=example,DC=com'
        }
    }
}
