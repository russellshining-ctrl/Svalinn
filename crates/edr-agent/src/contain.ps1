$ErrorActionPreference = 'Stop'
$env:PSModulePath = "$PSHOME\Modules"
$id = [guid]::ParseExact($env:SVALINN_LEASE, 'D').ToString('D')
$name = "Svalinn-Lease-$id"
$deadline = [DateTimeOffset]::FromUnixTimeSeconds([long]$env:SVALINN_LEASE_UNTIL)
# The only interpolation in the privileged recovery action is a canonical GUID.
# Do not execute a script from the data directory or accept a caller-provided path.
$cleanup = '$ErrorActionPreference="Stop";$env:PSModulePath="$PSHOME\Modules";$n="Svalinn-Lease-GUID";$rules=@(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Name -in @("$n-Inbound","$n-Outbound") });foreach($r in $rules){Remove-NetFirewallRule -InputObject $r};if(@(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object { $_.Name -in @("$n-Inbound","$n-Outbound") }).Count){throw "rules remain"};Get-ScheduledTask -TaskPath "\" | Where-Object TaskName -eq $n | Unregister-ScheduledTask -Confirm:$false'.Replace('GUID',$id)
switch ($env:SVALINN_LEASE_MODE) {
 'arm' {
  if ((Get-Service MpsSvc).Status -ne 'Running' -or (Get-Service Schedule).Status -ne 'Running') {throw 'services unavailable'}
  $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
  if ($profiles.Count -ne 3 -or @($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False' }).Count) {throw 'effective policy unsupported'}
  $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cleanup))
  $action = New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -Argument "-NoProfile -NonInteractive -EncodedCommand $encoded"
  $triggers = @((New-ScheduledTaskTrigger -Once -At $deadline.LocalDateTime),(New-ScheduledTaskTrigger -AtStartup))
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
  Register-ScheduledTask -TaskName $name -TaskPath '\' -User 'SYSTEM' -RunLevel Highest -Action $action -Settings $settings -Trigger $triggers | Out-Null
  if ((Get-ScheduledTask -TaskName $name -TaskPath '\').State -ne 'Ready'){ throw 'watchdog not armed' }
 }
 'apply' {
  if ((Get-ScheduledTask -TaskName $name -TaskPath '\').State -ne 'Ready' -or ($deadline-[DateTimeOffset]::Now).TotalSeconds -lt 25) {throw 'unsafe lease'}
  # Block non-loopback peers only. This never changes default policy or adapters.
  $remote=@('0.0.0.1-126.255.255.255','128.0.0.0-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
  foreach($direction in 'Inbound','Outbound'){
   $rule="$name-$direction"
   New-NetFirewallRule -Name $rule -DisplayName $rule -Direction $direction -Action Block -Enabled True -Profile Any -RemoteAddress $remote -PolicyStore PersistentStore | Out-Null
   $effective=Get-NetFirewallRule -Name $rule -PolicyStore ActiveStore
   if ($effective.Action -ne 'Block' -or $effective.Enabled -ne 'True'){throw 'rule ineffective'}
  }
 }
 'clear' { & ([scriptblock]::Create($cleanup)) }
 default {throw 'unknown operation'}
}
