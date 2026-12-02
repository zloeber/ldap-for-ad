# Reusable HTML building blocks shared by the report renderers.
# Every value passed to these helpers is HTML-encoded unless a parameter is
# explicitly documented as raw HTML (-Body, -Html, -Cell raw values).

function ConvertTo-LdapHtmlText {
    <#
    .SYNOPSIS
    HTML-encodes a value for safe inclusion in markup.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Position = 0)]
        [AllowNull()]
        [object]$Value
    )

    [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Get-LdapHtmlStyle {
    <#
    .SYNOPSIS
    Returns the shared inline stylesheet (without <style> tags).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    @'
:root{--bg:#0f1218;--fg:#e6e9ef;--mut:#9aa3b2;--card:#171b23;--bd:#2a303c;--acc:#5aa9ff;--warn:#f0b429;--bad:#ef5b5b;--ok:#3ecf8e}
@media (prefers-color-scheme:light){:root{--bg:#f7f8fa;--fg:#1b1f27;--mut:#5b6475;--card:#fff;--bd:#dde1e8;--acc:#1f6feb}}
*{box-sizing:border-box}body{margin:0;padding:28px 32px;background:var(--bg);color:var(--fg);font:14px/1.45 -apple-system,BlinkMacSystemFont,'Segoe UI',Inter,sans-serif}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 10px;border-bottom:1px solid var(--bd);padding-bottom:6px}
.meta{color:var(--mut);font-size:12.5px}.meta code{color:var(--fg)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px;margin-top:16px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:12px 14px}.card .v{font-size:22px;font-weight:650}.card .l{color:var(--mut);font-size:12px}
.card.warn .v{color:var(--warn)}.card.bad .v{color:var(--bad)}.card.ok .v{color:var(--ok)}
table{border-collapse:collapse;width:100%;background:var(--card);border:1px solid var(--bd);border-radius:8px;overflow:hidden;font-size:13px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--bd);vertical-align:top}th{color:var(--mut);font-weight:600;white-space:nowrap}table.s th{cursor:pointer;user-select:none}
tr:last-child td{border-bottom:0}td.n{text-align:right;font-variant-numeric:tabular-nums}td.dn{color:var(--mut);font-size:11.5px;word-break:break-all}
.flag{display:inline-block;padding:1px 6px;border-radius:9px;font-size:11px;margin:1px 2px 1px 0;border:1px solid var(--bd)}.flag.bad{color:var(--bad);border-color:var(--bad)}.flag.warn{color:var(--warn);border-color:var(--warn)}
details{margin:8px 0;background:var(--card);border:1px solid var(--bd);border-radius:8px}summary{padding:9px 12px;cursor:pointer;font-weight:600}
summary .c{float:right;color:var(--mut);font-weight:500}details table{border:0;border-top:1px solid var(--bd);border-radius:0}
.bar{height:6px;background:var(--bd);border-radius:3px;min-width:80px}.bar>i{display:block;height:6px;background:var(--acc);border-radius:3px}
input.f{width:320px;max-width:100%;padding:7px 10px;border-radius:7px;border:1px solid var(--bd);background:var(--card);color:var(--fg);margin:4px 0 10px}
ul.cav{color:var(--mut);font-size:13px}ul.cav li{margin:4px 0}
'@
}

function Get-LdapHtmlScript {
    <#
    .SYNOPSIS
    Returns the shared inline script (row filter and sortable tables), without <script> tags.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    @'
function flt(i,id){const q=i.value.toLowerCase();document.querySelectorAll('#'+id+' tr').forEach((r,n)=>{if(n)r.style.display=r.textContent.toLowerCase().includes(q)?'':'none'})}
document.querySelectorAll('table.s').forEach(t=>t.querySelectorAll('th').forEach((th,ci)=>th.onclick=()=>{const rows=[...t.rows].slice(1),asc=th.dataset.a!=='1';th.dataset.a=asc?'1':'0';rows.sort((a,b)=>{const x=a.cells[ci].textContent,y=b.cells[ci].textContent,nx=parseFloat(x),ny=parseFloat(y);return (isNaN(nx)||isNaN(ny)?x.localeCompare(y):nx-ny)*(asc?1:-1)});rows.forEach(r=>t.tBodies[0].appendChild(r))}))
'@
}

function New-LdapHtmlCard {
    <#
    .SYNOPSIS
    Builds a summary card. Class is one of '', 'ok', 'warn', 'bad'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter()][AllowNull()][object]$Value,
        [Parameter()][ValidateSet('', 'ok', 'warn', 'bad')][string]$Class = ''
    )

    "<div class='card $Class'><div class='v'>$(ConvertTo-LdapHtmlText $Value)</div><div class='l'>$(ConvertTo-LdapHtmlText $Label)</div></div>"
}

function New-LdapHtmlFlag {
    <#
    .SYNOPSIS
    Builds a small colored flag pill. Level is 'warn' or 'bad'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Text,
        [Parameter()][ValidateSet('warn', 'bad')][string]$Level = 'warn'
    )

    "<span class='flag $Level'>$(ConvertTo-LdapHtmlText $Text)</span>"
}

function New-LdapHtmlTable {
    <#
    .SYNOPSIS
    Builds a table from headers and rows.

    .DESCRIPTION
    Each row is an array of cells. A cell is encoded text by default, or a hashtable
    with Text (encoded) or Html (raw, caller-encoded) plus an optional Class
    ('n' numeric, 'dn' muted/wrapping). -Sortable makes headers click-to-sort.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string[]]$Header,
        [Parameter()][object[]]$Row = @(),
        [Parameter()][string]$Id,
        [Parameter()][switch]$Sortable
    )

    $attrs = ''
    if ($Id) { $attrs += " id='$(ConvertTo-LdapHtmlText $Id)'" }
    if ($Sortable) { $attrs += " class='s'" }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append("<table$attrs><tr>")
    foreach ($h in $Header) { [void]$sb.Append("<th>$(ConvertTo-LdapHtmlText $h)</th>") }
    [void]$sb.Append('</tr>')
    foreach ($r in $Row) {
        [void]$sb.Append('<tr>')
        foreach ($cell in @($r)) {
            $class = ''
            $content = ''
            $style = ''
            if ($cell -is [hashtable]) {
                if ($cell.Class) { $class = " class='$($cell.Class)'" }
                if ($cell.Style) { $style = " style='$($cell.Style)'" }
                $content = if ($cell.ContainsKey('Html')) { [string]$cell.Html } else { ConvertTo-LdapHtmlText $cell.Text }
            }
            else {
                $content = ConvertTo-LdapHtmlText $cell
            }
            [void]$sb.Append("<td$class$style>$content</td>")
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</table>')
    $sb.ToString()
}

function New-LdapHtmlCollapsible {
    <#
    .SYNOPSIS
    Builds a collapsible <details> section with a count badge.

    .DESCRIPTION
    -Html is raw, caller-encoded content (for example New-LdapHtmlTable output).
    The section is open when Count is between 1 and -OpenBelow.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Summary,
        [Parameter()][int]$Count = 0,
        [Parameter()][string]$Html = '',
        [Parameter()][int]$OpenBelow = 25
    )

    $open = if ($Count -gt 0 -and $Count -le $OpenBelow) { ' open' } else { '' }
    "<details$open><summary>$(ConvertTo-LdapHtmlText $Summary)<span class='c'>$Count</span></summary>$Html</details>"
}

function New-LdapHtmlDocument {
    <#
    .SYNOPSIS
    Wraps body markup in a complete self-contained HTML document.

    .DESCRIPTION
    -Title and -Meta are encoded; -MetaHtml, -Style and -Body are raw, caller-supplied markup.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter()][string]$MetaHtml = '',
        [Parameter()][string]$Style = '',
        [Parameter(Mandatory = $true)][string]$Body
    )

    @"
<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
<title>$(ConvertTo-LdapHtmlText $Title)</title>
<style>
$(Get-LdapHtmlStyle)
$Style
</style></head><body>
<h1>$(ConvertTo-LdapHtmlText $Title)</h1>
<div class='meta'>$MetaHtml</div>
$Body
<script>
$(Get-LdapHtmlScript)
</script></body></html>
"@
}
