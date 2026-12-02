function Get-LdapAdcsAuthorityInformationAccess {
    [CmdletBinding()]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    Invoke-LdapAdcsCommand -CommandName 'Get-CAAuthorityInformationAccess' -Arguments $Arguments
}
