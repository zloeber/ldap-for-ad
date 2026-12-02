function Restore-LdapAdcsRoleService {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    if ($PSCmdlet.ShouldProcess('ADCS', 'Restore CA role service')) {
        Invoke-LdapAdcsCommand -CommandName 'Restore-CARoleService' -Arguments $Arguments
    }
}
