BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../ldap-for-ad.psd1') -Force
}

Describe 'LDAP HTML helpers' {
    It 'encodes text, card values and table cells' {
        InModuleScope 'ldap-for-ad' {
            ConvertTo-LdapHtmlText '<a href="x">&' | Should -Be '&lt;a href=&quot;x&quot;&gt;&amp;'
            New-LdapHtmlCard -Label '<l>' -Value '<v>' -Class bad | Should -Be "<div class='card bad'><div class='v'>&lt;v&gt;</div><div class='l'>&lt;l&gt;</div></div>"
            $t = New-LdapHtmlTable -Header '<h>' -Row @(, @('<c>', @{ Text = '<n>'; Class = 'n' }, @{ Html = '<b>ok</b>' }))
            $t | Should -Match '<th>&lt;h&gt;</th>'
            $t | Should -Match '<td>&lt;c&gt;</td>'
            $t | Should -Match "<td class='n'>&lt;n&gt;</td>"
            $t | Should -Match '<td><b>ok</b></td>'
        }
    }

    It 'opens collapsibles only for small non-empty lists' {
        InModuleScope 'ldap-for-ad' {
            New-LdapHtmlCollapsible -Summary 's' -Count 0 | Should -Not -Match '<details open'
            New-LdapHtmlCollapsible -Summary 's' -Count 3 | Should -Match '<details open'
            New-LdapHtmlCollapsible -Summary 's' -Count 30 | Should -Not -Match '<details open'
        }
    }

    It 'builds a standalone document' {
        InModuleScope 'ldap-for-ad' {
            $d = New-LdapHtmlDocument -Title 'T<' -Body '<p>x</p>'
            $d | Should -Match '<title>T&lt;</title>'
            $d | Should -Match '<style>'
            $d | Should -Match '<p>x</p>'
            $d | Should -Not -Match 'https?://'
        }
    }
}
