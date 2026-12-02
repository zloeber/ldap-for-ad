function Publish-LdapAdcsCrl {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    if ($PSCmdlet.ShouldProcess('ADCS', 'Publish CRL')) {
        Invoke-LdapAdcsCommand -CommandName 'Publish-CRL' -Arguments $Arguments
    }
}
