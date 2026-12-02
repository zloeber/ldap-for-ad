function Confirm-LdapAdcsAttestationIdentityKeyInfo {
    [CmdletBinding()]
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [object[]]$Arguments
    )

    Invoke-LdapAdcsCommand -CommandName 'Confirm-CAAttestationIdentityKeyInfo' -Arguments $Arguments
}
