# DFT guest state collector: writes a JSON snapshot of processes, services,
# scheduled tasks, autorun registry values, TCP connections and files in
# commonly abused locations. Runs inside the disposable analysis VM only.
param([string]$Out)
$ErrorActionPreference = 'SilentlyContinue'
$o = [ordered]@{ collected_utc = (Get-Date).ToUniversalTime().ToString('o') }
$o.processes = @(Get-CimInstance Win32_Process | ForEach-Object {
    [ordered]@{ pid = $_.ProcessId; ppid = $_.ParentProcessId; name = $_.Name; path = $_.ExecutablePath; cmd = $_.CommandLine } })
$o.services = @(Get-CimInstance Win32_Service | ForEach-Object {
    [ordered]@{ name = $_.Name; path = $_.PathName; start = $_.StartMode; state = $_.State } })
$o.tasks = @(Get-ScheduledTask | ForEach-Object {
    [ordered]@{ name = $_.TaskPath + $_.TaskName; action = (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ') } })
$rel = @('Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce',
         'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows NT\CurrentVersion\Winlogon',
         'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')
$roots = @('Registry::HKEY_LOCAL_MACHINE') + @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -notlike '*_Classes' } |
         ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" })
$o.autoruns = @(foreach ($r in $roots) { foreach ($k in $rel) {
    $p = Get-ItemProperty -LiteralPath "$r\$k"
    if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
        [ordered]@{ key = ("$r\$k" -replace '^Registry::', ''); name = $_.Name; value = [string]$_.Value } } } } })
$o.connections = @(Get-NetTCPConnection | ForEach-Object {
    [ordered]@{ local = "$($_.LocalAddress):$($_.LocalPort)"; remote = "$($_.RemoteAddress):$($_.RemotePort)"; state = [string]$_.State; pid = $_.OwningProcess } })
$dirs = @($env:ProgramData, "$env:SystemRoot\Temp", "$env:SystemDrive\Users", "$env:SystemRoot\System32\Tasks",
          "$env:SystemRoot\System32\drivers", "$env:SystemDrive\Intel", "$env:SystemDrive\PerfLogs")
$o.files = @(foreach ($d in $dirs) {
    Get-ChildItem -LiteralPath $d -Recurse -File -Force | Select-Object -First 300000 | ForEach-Object {
        [ordered]@{ p = $_.FullName; s = $_.Length; m = $_.LastWriteTimeUtc.ToString('o') } } })
$o | ConvertTo-Json -Depth 4 -Compress | Out-File -Encoding utf8 -FilePath $Out
