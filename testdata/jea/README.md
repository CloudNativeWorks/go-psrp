# JEA endpoints for the live tests

`TestLiveJEA` and `TestLiveJEAEdges` need a JEA endpoint whose role
capability is `GoPsrpTest.psrc`; three more endpoints cover the edges.
On the test server, as an administrator (replace `DOMAIN\user` with the
test user):

```powershell
$mod = "$env:ProgramFiles\WindowsPowerShell\Modules\GoPsrpJEA"
New-Item -ItemType Directory -Force "$mod\RoleCapabilities" | Out-Null
New-ModuleManifest -Path "$mod\GoPsrpJEA.psd1"
Copy-Item GoPsrpTest.psrc "$mod\RoleCapabilities\"
Set-Content "$mod\RoleCapabilities\GoPsrpBroken.psrc" "@{ ModulesToImport = 'GoPsrpNoSuchModule'; VisibleCmdlets = 'Get-Date' }"

$user = 'DOMAIN\user'
# The endpoint the tests use.
New-PSSessionConfigurationFile -Path .\jea.pssc -SessionType RestrictedRemoteServer -RunAsVirtualAccount `
    -RoleDefinitions @{ $user = @{ RoleCapabilities = 'GoPsrpTest' } }
# The user has no role here (a group the user is not in).
New-PSSessionConfigurationFile -Path .\norole.pssc -SessionType RestrictedRemoteServer -RunAsVirtualAccount `
    -RoleDefinitions @{ 'BUILTIN\Backup Operators' = @{ RoleCapabilities = 'GoPsrpTest' } }
# The role imports a module that does not exist: the session cannot start.
New-PSSessionConfigurationFile -Path .\broken.pssc -SessionType RestrictedRemoteServer -RunAsVirtualAccount `
    -RoleDefinitions @{ $user = @{ RoleCapabilities = 'GoPsrpBroken' } }
# Scripts allowed, in ConstrainedLanguage.
New-PSSessionConfigurationFile -Path .\clm.pssc -SessionType Default -LanguageMode ConstrainedLanguage -RunAsVirtualAccount `
    -RoleDefinitions @{ $user = @{ RoleCapabilities = 'GoPsrpTest' } }

Register-PSSessionConfiguration -Name GoPsrpJEA -Path .\jea.pssc -Force
Register-PSSessionConfiguration -Name GoPsrpJEANoRole -Path .\norole.pssc -Force
Register-PSSessionConfiguration -Name GoPsrpJEABroken -Path .\broken.pssc -Force
Register-PSSessionConfiguration -Name GoPsrpJEACLM -Path .\clm.pssc -Force
```

Then run the tests with the usual `GOPSRP_HOST`, `GOPSRP_USER` and
`GOPSRP_PASSWORD`, and:

| Variable | Endpoint |
|---|---|
| `GOPSRP_JEA_ENDPOINT` | `GoPsrpJEA` (required for the JEA tests) |
| `GOPSRP_JEA_NOROLE_ENDPOINT` | `GoPsrpJEANoRole` |
| `GOPSRP_JEA_BROKEN_ENDPOINT` | `GoPsrpJEABroken` |
| `GOPSRP_JEA_CLM_ENDPOINT` | `GoPsrpJEACLM` |

`TestStressJEA` (with `GOPSRP_STRESS`) uses `GOPSRP_JEA_ENDPOINT` too.

The role capability is read when a session starts: after editing
`GoPsrpTest.psrc`, copy it again; the endpoints need no new registration.

Register from a console session, not over WinRM: registering restarts the
WinRM service, which ends the remote session doing it. Over WinRM, a
SYSTEM scheduled task running `Register-PSSessionConfiguration
-NoServiceRestart` works without a restart (measured on Windows Server
2022 and 2016); on Windows Server 2022 the service has also been seen to
hang in "Stop Pending" when a registration restarted it while remote
sessions were open.

Remove them afterwards with `Unregister-PSSessionConfiguration` (all four
names) and delete the module folder.

## A group managed service account (gMSA)

`TestLiveJEAGroupManagedServiceAccount` needs a JEA endpoint that runs as a
gMSA (`GroupManagedServiceAccount` instead of `RunAsVirtualAccount`), and a
file on another server that only the gMSA may read. A virtual account goes
to the network as the computer account; a gMSA goes as itself, so the
endpoint reads the file and a virtual-account endpoint with the same role
is refused it.

In the domain, as a domain administrator (the forest needs a KDS root key;
`Get-KdsRootKey` lists it):

```powershell
New-ADServiceAccount -Name gopsrp-gmsa -DNSHostName gopsrp-gmsa.example.com `
    -PrincipalsAllowedToRetrieveManagedPassword 'TESTSERVER$' -KerberosEncryptionType AES128,AES256
```

On the test server, as an administrator (`DOMAIN\user` is the test user):

```powershell
$mod = "$env:ProgramFiles\WindowsPowerShell\Modules\GoPsrpGmsa"
New-Item -ItemType Directory -Force "$mod\RoleCapabilities" | Out-Null
New-ModuleManifest -Path "$mod\GoPsrpGmsa.psd1"
Copy-Item GoPsrpGmsa.psrc "$mod\RoleCapabilities\"
New-PSSessionConfigurationFile -Path .\gmsa.pssc -SessionType RestrictedRemoteServer `
    -GroupManagedServiceAccount 'DOMAIN\gopsrp-gmsa' -RoleDefinitions @{ 'DOMAIN\user' = @{ RoleCapabilities = 'GoPsrpGmsa' } }
New-PSSessionConfigurationFile -Path .\va.pssc -SessionType RestrictedRemoteServer -RunAsVirtualAccount `
    -RoleDefinitions @{ 'DOMAIN\user' = @{ RoleCapabilities = 'GoPsrpGmsa' } }
Register-PSSessionConfiguration -Name GoPsrpGmsa -Path .\gmsa.pssc -Force
Register-PSSessionConfiguration -Name GoPsrpGmsaVA -Path .\va.pssc -Force
```

On the other server, a share and a folder only the gMSA may read:

```powershell
New-Item -ItemType Directory C:\GoPsrpGmsaShare | Out-Null
Set-Content C:\GoPsrpGmsaShare\proof.txt 'gopsrp-gmsa proof'
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($who in 'BUILTIN\Administrators', 'NT AUTHORITY\SYSTEM') {
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($who, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule('DOMAIN\gopsrp-gmsa$', 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
Set-Acl C:\GoPsrpGmsaShare $acl
New-SmbShare -Name GoPsrpGmsa -Path C:\GoPsrpGmsaShare -ReadAccess 'DOMAIN\gopsrp-gmsa$'
```

| Variable | Value |
|---|---|
| `GOPSRP_JEA_GMSA_ENDPOINT` | `GoPsrpGmsa` |
| `GOPSRP_JEA_GMSA_ACCOUNT` | `DOMAIN\gopsrp-gmsa$` (the name the session reports) |
| `GOPSRP_JEA_GMSA_SHARE` | `\\otherserver.example.com\GoPsrpGmsa\proof.txt` |
| `GOPSRP_JEA_GMSA_VA_ENDPOINT` | `GoPsrpGmsaVA` (optional: must be refused the file) |

Measured on Windows Server 2022 and 2016 (each reading the other's share):
the endpoint ran as the gMSA without `Install-ADServiceAccount` on the
server (the ActiveDirectory module was not installed); allowing the
computer account in `PrincipalsAllowedToRetrieveManagedPassword` was
enough, with no restart. Registration over WinRM needs the SYSTEM
scheduled task described above, as for the other endpoints.

Remove afterwards: `Unregister-PSSessionConfiguration` for both names, the
module folder, `Remove-SmbShare GoPsrpGmsa` and the folder, and
`Remove-ADServiceAccount gopsrp-gmsa`.
