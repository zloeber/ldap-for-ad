function New-LdapRandomPassword {
    [CmdletBinding()]
    param(
        [Parameter()]
        [ValidateRange(12, 256)]
        [int]$Length = 20
    )

    $chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{}'
    $bytes = New-Object byte[] ($Length)
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)

    $password = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })

    if ($password -notmatch '[A-Z]') { $password = 'A' + $password.Substring(1) }
    if ($password -notmatch '[a-z]') { $password = 'a' + $password.Substring(1) }
    if ($password -notmatch '[0-9]') { $password = '1' + $password.Substring(1) }
    if ($password -notmatch '[^a-zA-Z0-9]') { $password = '!' + $password.Substring(1) }

    $password
}
