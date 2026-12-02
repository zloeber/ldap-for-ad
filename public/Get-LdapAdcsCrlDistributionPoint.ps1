function Get-LdapAdcsCrlDistributionPoint {
    [CmdletBinding()]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    Invoke-LdapAdcsCommand -CommandName 'Get-CACrlDistributionPoint' -Arguments $Arguments
}
