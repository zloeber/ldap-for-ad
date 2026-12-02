function Get-LdapAdcsTemplate {
    [CmdletBinding()]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    Invoke-LdapAdcsCommand -CommandName 'Get-CATemplate' -Arguments $Arguments
}
