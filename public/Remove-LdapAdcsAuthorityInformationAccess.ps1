function Remove-LdapAdcsAuthorityInformationAccess {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    if ($PSCmdlet.ShouldProcess('ADCS', 'Remove AIA location')) {
        Invoke-LdapAdcsCommand -CommandName 'Remove-CAAuthorityInformationAccess' -Arguments $Arguments
    }
}
