function Update-LdapADAccountPassword {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true)]
        [String] $Account,

        [Parameter()]
        [securestring]$Password,

        [Parameter()]
        [ValidateRange(12, 256)]
        [int]$GeneratedPasswordLength = 20,

        [Parameter()]
        [String] $pwdAttribute = "unicodePwd",

        [Parameter(Mandatory = $true)]
        [Novell.Directory.Ldap.LdapConnection] $Connection,

        [Parameter()]
        [Switch] $ReturnPassword
    )

    $generatedPassword = $null
    if (-not $Password) {
        $generatedPassword = New-LdapRandomPassword -Length $GeneratedPasswordLength
        $secureGenerated = [System.Security.SecureString]::new()
        foreach ($character in $generatedPassword.ToCharArray()) {
            $secureGenerated.AppendChar($character)
        }
        $secureGenerated.MakeReadOnly()
        $Password = $secureGenerated
    }

    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
    try {
        $plainPassword = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        $securePasswordString = [Text.Encoding]::Unicode.GetBytes(('"{0}"' -f $plainPassword))

        if ($PSCmdlet.ShouldProcess($Account, "Set Account Password")) {
            try {
                $user = Get-LdapAccount -Name $Account -Connection $Connection
                $userDn = $user.dn
            } 
            catch {
                throw $PSItem
            }

            if ($userDn) {
                $ldapAttribute = [Novell.Directory.Ldap.LdapAttribute]::new($pwdAttribute, $securePasswordString)
                $ldapModification = [Novell.Directory.Ldap.LdapModification]::new([Novell.Directory.Ldap.LdapModification]::Replace, $ldapAttribute)

                try {
                    Wait-LdapTask ($Connection.ModifyAsync($userDn, $ldapModification, [System.Threading.CancellationToken]::None))
                    if ($ReturnPassword -and $generatedPassword) {
                        return $generatedPassword
                    }
                } 
                catch {
                    throw "Failed to update password for user '$Account'. $($_.Exception.Message)"
                }
            } 
            else {
                throw "Account [ $($Account) ] does not exist"
            }
        }
    }
    finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}