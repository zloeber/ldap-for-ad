function Set-Bit {
    param (
        [Parameter(Mandatory = $true)]
        [int]$Number,
        [Parameter(Mandatory = $true)]
        [int]$Bit,
        [Parameter()]
        [ValidateSet("0", "1")]
        [string]$Value = "0"
    )

    $NumberAsBinary = [Convert]::ToString($Number, 2)
    $NumberAsString = $NumberAsBinary.PadLeft(32, '0')
    $NumberAsArray = $NumberAsString.ToCharArray()
    $NumberAsArray[$NumberAsArray.Length - $Bit] = $Value
    $NumberAsString = -join $NumberAsArray
    $Number = [Convert]::ToInt32($NumberAsString, 2)

    return $Number
}
