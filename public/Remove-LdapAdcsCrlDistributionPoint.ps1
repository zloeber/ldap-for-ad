function Remove-LdapAdcsCrlDistributionPoint {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    if ($PSCmdlet.ShouldProcess('ADCS', 'Remove CRL distribution point')) {
        Invoke-LdapAdcsCommand -CommandName 'Remove-CACrlDistributionPoint' -Arguments $Arguments
    }
}
