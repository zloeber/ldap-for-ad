function Confirm-LdapAdcsEndorsementKeyInfo {
    [CmdletBinding()]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    Invoke-LdapAdcsCommand -CommandName 'Confirm-CAEndorsementKeyInfo' -Arguments $Arguments
}
