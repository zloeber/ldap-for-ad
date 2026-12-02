function Backup-LdapAdcsRoleService {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    if ($PSCmdlet.ShouldProcess('ADCS', 'Backup CA role service')) {
        Invoke-LdapAdcsCommand -CommandName 'Backup-CARoleService' -Arguments $Arguments
    }
}
