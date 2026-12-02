function Add-LdapAdcsCrlDistributionPoint {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    if ($PSCmdlet.ShouldProcess('ADCS', 'Add CRL distribution point')) {
        Invoke-LdapAdcsCommand -CommandName 'Add-CACrlDistributionPoint' -Arguments $Arguments
    }
}
