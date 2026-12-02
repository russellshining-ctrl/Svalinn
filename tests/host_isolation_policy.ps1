# Strictly non-privileged adapter test. No native firewall or scheduler cmdlet runs.
$ErrorActionPreference='Stop'
$PSModuleAutoLoadingPreference='None'
$policy=[scriptblock]::Create([IO.File]::ReadAllText(([IO.Path]::Combine($PSScriptRoot,'../crates/edr-agent/src/contain.ps1'))))
$env:SVALINN_LEASE=[guid]::NewGuid().ToString('D')
$env:SVALINN_LEASE_MODE='apply'
$env:SVALINN_LEASE_UNTIL=[DateTimeOffset]::Now.AddMinutes(5).ToUnixTimeSeconds().ToString()
$seen=[System.Collections.Generic.List[object]]::new()
$armed=$false
function Get-ScheduledTask {param($TaskName,$TaskPath) if (!$armed){throw 'mock: unarmed'}; @{State='Ready'} }
function New-NetFirewallRule {param($Name,$DisplayName,$Direction,$Action,$Enabled,$Profile,$RemoteAddress,$PolicyStore) $seen.Add(@{Direction=$Direction;Action=$Action;Addresses=$RemoteAddress;Store=$PolicyStore;Name=$Name}) }
function Get-NetFirewallRule {param($Name,$PolicyStore) @{Action='Block';Enabled='True'} }
try { & $policy; throw 'gate accepted missing watchdog' } catch {if($_.Exception.Message -ne 'mock: unarmed'){throw}}
if($seen.Count){throw 'firewall touched before arming'}
$armed=$true
& $policy
if ($seen.Count -ne 2 -or $seen[0].Direction -ne 'Inbound' -or $seen[1].Direction -ne 'Outbound'){throw 'directions'}
function CmpIP ($a,$b) {
 $aa=([ipaddress]::Parse($a)).GetAddressBytes();$bb=([ipaddress]::Parse($b)).GetAddressBytes()
 if($aa.Length -ne $bb.Length){throw 'incomparable'}
 for($i=0;$i -lt $aa.Length;$i++){if($aa[$i] -ne $bb[$i]){return ([int]$aa[$i]-[int]$bb[$i])}};return 0
}
foreach($r in $seen){
 if($r.Action -ne 'Block' -or $r.Store -ne 'PersistentStore' -or $r.Name -ne "Svalinn-Lease-$env:SVALINN_LEASE-$($r.Direction)"){throw 'unowned or unbounded rule'}
 foreach($ip in @('127.0.0.1','127.99.1.2','127.255.255.255','::1','192.0.2.5','198.51.100.22','2001:db8::1','fe80::5')){
  $blocked=$false
  foreach($range in $r.Addresses){
   $lo,$hi=$range.Split('-')
   if(([ipaddress]$ip).AddressFamily -eq ([ipaddress]$lo).AddressFamily -and (CmpIP $ip $lo) -ge 0 -and (CmpIP $ip $hi) -le 0){$blocked=$true}
  }
  if($blocked -eq ([ipaddress]::IsLoopback([ipaddress]$ip))){throw "unexpected policy for $ip"}
 }
}
'PASS: actual adapter with fake OS: unarmed = zero writes; both rules preserve IPv4/IPv6 loopback and block sample remote peers.'


# Drive the real probe/arm switch and readiness checks, replacing only the
# token query in this test-local scriptblock. Never execute a real OS mutation.
$ast=$policy.Ast.Find({param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq 'Test-IsolationAdministrator'},$true)
$mockPolicy=[scriptblock]::Create($policy.ToString().Replace($ast.Extent.Text,'function Test-IsolationAdministrator { return $admin }'))
function Get-Service {param($Name) @{Status=$(if ($Name -eq $stopped){'Stopped'}else{'Running'})} }
function Get-NetFirewallProfile {param($PolicyStore)
 if($PolicyStore -ne 'ActiveStore'){throw 'wrong policy store'}
 foreach($i in 1..$profileCount){[pscustomobject]@{Enabled=$enabled;AllowLocalFirewallRules=$local}}
}
function Register-ScheduledTask {throw 'unexpected mutation'}
function New-ScheduledTaskAction {throw 'unexpected arm'}
$admin=$true;$stopped='';$profileCount=3;$enabled='True';$local='NotConfigured'
$env:SVALINN_LEASE_MODE='probe'
& $mockPolicy
foreach($mode in 'probe','arm'){
 $env:SVALINN_LEASE_MODE=$mode
 foreach($case in 'token','MpsSvc','Schedule','profiles','enabled','rules'){
  $admin=$case -ne 'token'
  $stopped=$case
  $profileCount=if($case -eq 'profiles'){2}else{3}
  $enabled=if($case -eq 'enabled'){'False'}else{'True'}
  $local=if($case -eq 'rules'){'False'}else{'NotConfigured'}
  try {& $mockPolicy;throw "unexpected acceptance: $case"} catch {
   $expected=switch($case){
    'token' {'administrator or SYSTEM token required'}
    'MpsSvc' {'service not running: MpsSvc'}
    'Schedule' {'service not running: Schedule'}
    default {'effective policy unsupported'}
   }
   if($_.Exception.Message -ne $expected){throw}
  }
 }
}
if($seen.Count -ne 2){throw 'unexpected firewall mutation'}
'PASS: probe is read-only; probe and arm both reject insufficient token, stopped services, incomplete/disabled profiles or disabled local rules.'
