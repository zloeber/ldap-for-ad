function Add-LdapAdcsTemplate {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    if ($PSCmdlet.ShouldProcess('ADCS', 'Add CA template')) {
        Invoke-LdapAdcsCommand -CommandName 'Add-CATemplate' -Arguments $Arguments
    }
}
