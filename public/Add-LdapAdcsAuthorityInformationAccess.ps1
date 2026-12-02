function Add-LdapAdcsAuthorityInformationAccess {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    if ($PSCmdlet.ShouldProcess('ADCS', 'Add AIA location')) {
        Invoke-LdapAdcsCommand -CommandName 'Add-CAAuthorityInformationAccess' -Arguments $Arguments
    }
}
