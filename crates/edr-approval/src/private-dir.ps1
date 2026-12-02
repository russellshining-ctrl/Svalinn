$ErrorActionPreference = 'Stop'
try {
    $dir = [IO.DirectoryInfo]::new($env:SVALINN_APPROVAL_ROOT)
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    if (!$dir.Exists) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetOwner($sid)
        $acl.SetAccessRuleProtection($true, $false)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        $dir.Create($acl)
    }
    $dir.Refresh()
    if (!$dir.Exists -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) { exit 1 }
    $acl = $dir.GetAccessControl()
    if (!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid) { exit 1 }
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if ($rules.Count -ne 1 -or $rules[0].IdentityReference -ne $sid -or
        $rules[0].AccessControlType -ne 'Allow' -or $rules[0].FileSystemRights -ne 'FullControl' -or
        $rules[0].InheritanceFlags -ne 'ContainerInherit,ObjectInherit' -or
        $rules[0].PropagationFlags -ne 'None') { exit 1 }
    exit 0
} catch { exit 1 }
