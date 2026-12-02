function Enable-LdapADAccount {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true)]
        [String] $Account,

        [Parameter(mandatory = $false)]
        [Int] $UACOverride = 512,

        [Parameter(Mandatory = $true)]
        [Novell.Directory.Ldap.LdapConnection] $Connection,

        [Parameter(Mandatory = $false)]
        [Switch] $Force
    )

    process {
        try {
            $user = Get-LdapAccount -Name $Account -Connection $Connection -Attributes @('userAccountControl')
        }
        catch {
            throw $PSItem
        }

        if (-not $user) {
            throw "Account '$Account' does not exist."
        }

        $userDn = $user.dn
        $uac = [int]$user.userAccountControl
        $isDisabled = 'ACCOUNTDISABLE' -in (Get-AccountControlStatus -UserAccountControl $uac)

        if (-not $isDisabled -and -not $Force) {
            Write-Verbose "Account '$Account' is already enabled."
            return
        }

        if ($PSCmdlet.ShouldProcess($Account, "Enable Account")) {
            if ($null -ne $UACOverride) {
                $newAccountControl = $UACOverride
            }
            else {
                $newAccountControl = Set-Bit -Number $uac -Bit 2 -Value "0"
            }

            $ldapAttribute = [Novell.Directory.Ldap.LdapAttribute]::new("userAccountControl", @("$newAccountControl"))
            $ldapModification = [Novell.Directory.Ldap.LdapModification]::new([Novell.Directory.Ldap.LdapModification]::REPLACE, $ldapAttribute)

            try {
                Wait-LdapTask ($Connection.ModifyAsync($userDn, $ldapModification, [System.Threading.CancellationToken]::None))
            }
            catch {
                throw "Failed to enable account '$Account'. $($_.Exception.Message)"
            }
        }
    }
}