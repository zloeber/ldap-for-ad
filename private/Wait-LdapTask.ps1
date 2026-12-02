function Wait-LdapTask {
    <#
    .SYNOPSIS
    Synchronously waits for a Novell.Directory.Ldap 4.x async operation.

    .DESCRIPTION
    Novell.Directory.Ldap.NETStandard 4.x only exposes *Async methods. This helper
    unwraps the Task and rethrows the original exception (not an AggregateException).
    The awaiter result of a plain Task is a VoidTaskResult object that would otherwise
    leak into the pipeline, so it is discarded unless -PassThru is given.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [System.Threading.Tasks.Task]$Task,

        [Parameter()]
        [switch]$PassThru
    )

    $result = $Task.GetAwaiter().GetResult()
    if ($PassThru) {
        $result
    }
}
