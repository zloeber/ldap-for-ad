function Get-LdapAdcsCertificationAuthority {
    [CmdletBinding()]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    Invoke-LdapAdcsCommand -CommandName 'Get-CertificationAuthority' -Arguments $Arguments
}
