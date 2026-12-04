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
