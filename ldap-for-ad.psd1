@{
    RootModule        = 'ldap-for-ad.psm1'
    ModuleVersion     = '2.0.0'
    GUID              = 'a1d3e19f-eae4-48f1-be86-93423a3979e0'
    Author            = 'ldap-for-ad contributors'
    CompanyName       = ''
    Copyright         = '(c) ldap-for-ad contributors. All rights reserved.'
    Description       = 'Lightweight LDAP helpers for Active Directory plus ADCS wrapper commands.'
    FunctionsToExport = @('*')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    PrivateData       = @{
        PSData = @{
            Tags = @('LDAP', 'ActiveDirectory', 'ADCS')
        }
    }
}
