function Remove-LdapAdcsTemplate {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    if ($PSCmdlet.ShouldProcess('ADCS', 'Remove CA template')) {
        Invoke-LdapAdcsCommand -CommandName 'Remove-CATemplate' -Arguments $Arguments
    }
}
