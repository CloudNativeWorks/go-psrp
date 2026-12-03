# JEA endpoint for the live tests

`TestLiveJEA` needs a JEA endpoint whose role capability is
`GoPsrpTest.psrc`. On the test server, as an administrator:

```powershell
$mod = "$env:ProgramFiles\WindowsPowerShell\Modules\GoPsrpJEA"
New-Item -ItemType Directory -Force "$mod\RoleCapabilities" | Out-Null
New-ModuleManifest -Path "$mod\GoPsrpJEA.psd1"
Copy-Item GoPsrpTest.psrc "$mod\RoleCapabilities\"
New-PSSessionConfigurationFile -Path .\jea.pssc -SessionType RestrictedRemoteServer `
    -RunAsVirtualAccount -RoleDefinitions @{ 'DOMAIN\user' = @{ RoleCapabilities = 'GoPsrpTest' } }
Register-PSSessionConfiguration -Name GoPsrpJEA -Path .\jea.pssc -Force
```

Then run the tests with `GOPSRP_JEA_ENDPOINT=GoPsrpJEA` (and the usual
`GOPSRP_HOST`, `GOPSRP_USER`, `GOPSRP_PASSWORD`).

Register from a console session, not over WinRM: registering restarts the
WinRM service, which ends the remote session doing it. On Windows Server
2022 the service has also been seen to hang in "Stop Pending" when the
registration ran from a scheduled task while remote sessions were open.

Remove it afterwards with `Unregister-PSSessionConfiguration GoPsrpJEA`
and delete the module folder.
