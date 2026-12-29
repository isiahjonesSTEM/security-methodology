# ISA/IEC 62443-3-3 / 4-2 SL-3 checklist commands - Windows 11 and Windows Server 2026

Every command from the Microsoft Windows 11 and Microsoft Windows Server 2026 62443 SL-3 checklists, plus capture commands for each 3-3 SR and 4-2 CR / HDR requirement on those checklists (58 requirements, 287 commands). Each line is complete on its own: copy it, paste it into a PowerShell window and press Enter. It writes one file into the folder PowerShell is in, named for the host, the requirement and what the file holds.

## How to run

1. Open Windows PowerShell as administrator (Start > type PowerShell > Run as administrator). The lines are PowerShell; from a Command Prompt type powershell first.

2. Go to the folder that should hold the output, or stay in the current one. Every file is written to the current folder:

```powershell
Set-Location "D:\Evidence\Site1\WS01"
```

3. Start the session record and the collection-info file (who, when, where):

```powershell
Start-Transcript -Path ".\${env:COMPUTERNAME}_00_Transcript.txt" -Append
& { "Collected: $(Get-Date -Format o)"; "Host: $env:COMPUTERNAME"; "Collector: $(whoami)"; "Folder: $PWD"; whoami /all } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_00_Collection-Info.txt" -Width 4096 -Encoding utf8
```

4. Run commands one at a time from the requirement sections below, or paste the whole block in "Run all commands together" at the end. AD commands are kept in their own block; run them only on a domain controller or where the domain is in scope.

5. Close out: hash every file and stop the session record.

```powershell
Get-ChildItem ".\${env:COMPUTERNAME}_*" -File | Where-Object { $_.Name -notlike '*_00_Transcript.txt' -and $_.Name -notlike '*_00_Manifest_SHA256.csv' } | Get-FileHash -Algorithm SHA256 | Select-Object @{n='File';e={Split-Path $_.Path -Leaf}}, Hash | Export-Csv -Path ".\${env:COMPUTERNAME}_00_Manifest_SHA256.csv" -NoTypeInformation -Encoding UTF8
Stop-Transcript
Get-FileHash ".\${env:COMPUTERNAME}_00_Transcript.txt", ".\${env:COMPUTERNAME}_00_Manifest_SHA256.csv" -Algorithm SHA256
```

## Output files

File name: `<HOSTNAME>`_`<requirement>`_`<content>`.`<ext>`, for example WS01_SR-CR-1.1_Local-User-Accounts.csv or WS01_HDR-3.14_Boot-Integrity-Flags.txt. The requirement part is the checklist label with "/" and spaces written as "-" (SR/CR 1.1 = SR-CR-1.1, SR/HDR 2.4 = SR-HDR-2.4, CR 1.14 = CR-1.14). .txt = command output and any error message; .csv = table; .inf = secedit export; .html = gpresult report; .xml = AppLocker policy; .evtx = event log; .bin = Secure Boot variable. An error message or an empty CSV in a file is evidence too (for example "not configured" or "nothing found").

## Read-only and evidence handling

Every command only reads configuration, state and logs. None changes the host. secedit writes its own log under %windir%\security\logs; all evidence files go only to the current folder.

Never collected: BitLocker recovery passwords (do not run manage-bde -protectors -get), Wi-Fi keys (do not add key=clear to netsh wlan), the Winlogon DefaultPassword value (only whether one exists), password hashes. Do not use Win32_Product (it triggers MSI repair), cipher /w, sfc /scannow or any Set-, Enable-, Disable- or Remove- command during V&V.

Event-log exports and user lists contain user and computer names. Store the whole folder only on the encrypted evidence share, follow the project retention / classification policy and never email it in cleartext.

Run elevated: without administrator rights many commands return "Access is denied". Some commands exist only on newer builds (CiTool.exe: Windows 11 22H2 and later / Windows Server 2025 and later) or only on one platform; these are marked or return a "not recognized" message that shows the feature is absent.

Checklist steps that use a GUI (secpol.msc, gpedit.msc, lusrmgr.msc, certlm.msc, rsop.msc, winver, Event Viewer, UEFI setup) are captured by screenshot or photo; the commands below collect the same settings as files.

## FR 1 - Identification & Authentication Control (IAC)

### SR/CR 1.1 - Human user identification & authentication

**Output:** `<HOST>_SR-CR-1.1_Local-User-Accounts.csv`
```powershell
& { Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordLastSet, PasswordExpires, UserMayChangePassword, LastLogon, PrincipalSource, SID, Description } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.1_Local-User-Accounts.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-1.1_Guest-Builtin-Account.txt`
```powershell
& { Get-LocalUser | Where-Object { $_.SID -like 'S-1-5-21-*-501' } | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Guest-Builtin-Account.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.1_Guest-net-user.txt`
```powershell
& { net user guest } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Guest-net-user.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.1_Winlogon-AutoAdminLogon.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Winlogon-AutoAdminLogon.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.1_Collector-Groups.txt`
```powershell
& { whoami /groups } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Collector-Groups.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.1_Winlogon-AutoLogon.txt`
```powershell
& { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' | Select-Object AutoAdminLogon, ForceAutoLogon, DefaultUserName, DefaultDomainName, CachedLogonsCount, @{n='DefaultPasswordPresent';e={[bool]$_.DefaultPassword}} | Format-List } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Winlogon-AutoLogon.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.1_Logon-Policy-System.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Logon-Policy-System.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.1_Blank-Password-Limit.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LimitBlankPasswordUse } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Blank-Password-Limit.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.1_Logged-On-Users.txt`
```powershell
& { query user } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Logged-On-Users.txt" -Width 4096 -Encoding utf8
```

### SR/CR 1.2 - Software process & device identification & authentication

**Output:** `<HOST>_SR-CR-1.2_Service-RunAs-Accounts.csv`
```powershell
& { Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.2_Service-RunAs-Accounts.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-1.2_ScheduledTask-RunAs.csv`
```powershell
& { Get-ScheduledTask | Select-Object TaskPath, TaskName, State, @{n='RunAs';e={$_.Principal.UserId}}, @{n='GroupId';e={$_.Principal.GroupId}}, @{n='LogonType';e={$_.Principal.LogonType}}, @{n='RunLevel';e={$_.Principal.RunLevel}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.2_ScheduledTask-RunAs.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-1.2_Machine-Domain-Identity.txt`
```powershell
& { Get-CimInstance Win32_ComputerSystem | Format-List Name, DNSHostName, Domain, PartOfDomain, DomainRole, Workgroup } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.2_Machine-Domain-Identity.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.2_Entra-AD-Join-Status.txt`
```powershell
& { dsregcmd /status } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.2_Entra-AD-Join-Status.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.2_Wired-8021X-Status.txt`
```powershell
& { netsh lan show interfaces } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.2_Wired-8021X-Status.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.2_IPsec-Rules-Active.csv`
```powershell
& { Get-NetIPsecRule -PolicyStore ActiveStore | Select-Object Name, DisplayName, Enabled, Mode, InboundSecurity, OutboundSecurity, Phase1AuthSet, Phase2AuthSet, PolicyStoreSourceType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.2_IPsec-Rules-Active.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-1.2_AD-Computers.csv [Active Directory - domain controller or domain in scope]`
```powershell
& { Get-ADComputer -Filter * -Properties OperatingSystem, OperatingSystemServicePack, IPv4Address, LastLogonDate | Select-Object Name, DNSHostName, OperatingSystem, OperatingSystemServicePack, IPv4Address, LastLogonDate } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.2_AD-Computers.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-1.2_AD-Managed-Service-Accounts.csv [Active Directory - domain controller or domain in scope]`
```powershell
& { Get-ADServiceAccount -Filter * | Select-Object Name, ObjectClass, Enabled, DistinguishedName } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.2_AD-Managed-Service-Accounts.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 1.3 - Account management

**Output:** `<HOST>_SR-CR-1.3_Local-Administrators.txt`
```powershell
& { net localgroup administrators } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.3_Local-Administrators.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.3_Local-Group-Members.csv`
```powershell
& { Get-LocalGroup | ForEach-Object { $g = $_.Name; Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue | Select-Object @{n='Group';e={$g}}, Name, ObjectClass, PrincipalSource, SID } } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.3_Local-Group-Members.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-1.3_Local-Users-Lifecycle.csv`
```powershell
& { Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, AccountExpires, Description, SID } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.3_Local-Users-Lifecycle.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-1.3_LAPS-Policy.txt`
```powershell
& { 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config', 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' | ForEach-Object { '== ' + $_; if (Test-Path $_) { Get-ItemProperty $_ | Format-List * } else { 'not present' } } } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.3_LAPS-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.3_AD-Users.csv [Active Directory - domain controller or domain in scope]`
```powershell
& { Get-ADUser -Filter * -Properties DisplayName, Department, Title, EmailAddress, LastLogonDate, Enabled | Select-Object Name, SamAccountName, DisplayName, Department, Title, EmailAddress, LastLogonDate, Enabled } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.3_AD-Users.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-1.3_AD-Groups-And-Members.csv [Active Directory - domain controller or domain in scope]`
```powershell
& { Get-ADGroup -Filter * | ForEach-Object { $group = $_.Name; Get-ADGroupMember -Identity $_ | Select-Object @{Name='GroupName';Expression={$group}}, Name, SamAccountName, ObjectClass } } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.3_AD-Groups-And-Members.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 1.4 - Identifier management

**Output:** `<HOST>_SR-CR-1.4_Builtin-Accounts-500-501-503-504.txt`
```powershell
& { Get-LocalUser | Where-Object { $_.SID -match '-(500|501|503|504)$' } | Format-List Name, Enabled, SID, Description, LastLogon } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.4_Builtin-Accounts-500-501-503-504.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.4_Local-Identifiers-SID.csv`
```powershell
& { Get-LocalUser | Select-Object Name, FullName, SID, Enabled, PrincipalSource } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.4_Local-Identifiers-SID.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-1.4_Local-User-Names.txt`
```powershell
& { net user } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.4_Local-User-Names.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.4_AD-Duplicate-UPN.csv [Active Directory - domain controller or domain in scope]`
```powershell
& { Get-ADUser -Filter * -Properties UserPrincipalName | Where-Object UserPrincipalName | Group-Object UserPrincipalName | Where-Object Count -gt 1 | Select-Object Name, Count } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.4_AD-Duplicate-UPN.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 1.5 - Authenticator management

**Output:** `<HOST>_SR-CR-1.5_Security-Policy-Export.inf`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-1.5_Security-Policy-Export.inf"; secedit /export /cfg $f /areas SECURITYPOLICY
```

**Output:** `<HOST>_SR-CR-1.5_Credential-Guard-VBS.txt`
```powershell
& { Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.5_Credential-Guard-VBS.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.5_LSA-Protection.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.5_LSA-Protection.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.5_WDigest-Cleartext-Setting.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v UseLogonCredential } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.5_WDigest-Cleartext-Setting.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.5_Stored-Credential-Names.txt`
```powershell
& { cmdkey /list } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.5_Stored-Credential-Names.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.5_WHfB-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\PassportForWork" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.5_WHfB-Policy.txt" -Width 4096 -Encoding utf8
```

### SR 1.6 - Wireless access management

**Output:** `<HOST>_SR-1.6_Network-Adapters.csv`
```powershell
& { Get-NetAdapter -IncludeHidden | Select-Object Name, InterfaceDescription, MediaType, PhysicalMediaType, Status, MacAddress, LinkSpeed, HardwareInterface } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-1.6_Network-Adapters.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-1.6_WLAN-Interfaces.txt`
```powershell
& { netsh wlan show interfaces } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-1.6_WLAN-Interfaces.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-1.6_WLAN-Profiles.txt`
```powershell
& { netsh wlan show profiles } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-1.6_WLAN-Profiles.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-1.6_Bluetooth-Devices.csv`
```powershell
& { Get-PnpDevice -Class Bluetooth | Select-Object Status, FriendlyName, InstanceId } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-1.6_Bluetooth-Devices.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 1.7 - Strength of password-based authentication

**Output:** `<HOST>_SR-CR-1.7_Password-Policy-net-accounts.txt`
```powershell
& { net accounts } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.7_Password-Policy-net-accounts.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.7_Password-Policy-Export.inf`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-1.7_Password-Policy-Export.inf"; secedit /export /cfg $f /areas SECURITYPOLICY
```

**Output:** `<HOST>_SR-CR-1.7_Password-Length-Limits.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\SAM" /v RelaxMinimumPasswordLengthLimits } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.7_Password-Length-Limits.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.7_AD-Default-Password-Policy.txt [Active Directory - domain controller or domain in scope]`
```powershell
& { Get-ADDefaultDomainPasswordPolicy | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.7_AD-Default-Password-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.7_AD-Fine-Grained-Password-Policies.txt [Active Directory - domain controller or domain in scope]`
```powershell
& { Get-ADFineGrainedPasswordPolicy -Filter * | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.7_AD-Fine-Grained-Password-Policies.txt" -Width 4096 -Encoding utf8
```

### SR/CR 1.8 - Public key infrastructure (PKI) certificates

**Output:** `<HOST>_SR-CR-1.8_Machine-Certificates.csv`
```powershell
& { Get-ChildItem Cert:\LocalMachine\My | Select-Object Subject, Issuer, Thumbprint, NotBefore, NotAfter, HasPrivateKey, @{n='SelfSigned';e={$_.Subject -eq $_.Issuer}}, @{n='EKU';e={($_.EnhancedKeyUsageList.FriendlyName) -join ';'}}, @{n='DNSNames';e={($_.DnsNameList.Unicode) -join ';'}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.8_Machine-Certificates.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-1.8_Remote-Desktop-Certificate.txt`
```powershell
& { Get-ChildItem 'Cert:\LocalMachine\Remote Desktop' | Format-List Subject, Issuer, Thumbprint, NotAfter } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.8_Remote-Desktop-Certificate.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.8_RDP-TLS-Settings.txt`
```powershell
& { Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'" | Format-List TerminalName, SSLCertificateSHA1Hash, SecurityLayer, MinEncryptionLevel, UserAuthenticationRequired } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.8_RDP-TLS-Settings.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.8_WinRM-Listeners.txt`
```powershell
& { winrm enumerate winrm/config/listener } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.8_WinRM-Listeners.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.8_Cert-AutoEnrollment-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.8_Cert-AutoEnrollment-Policy.txt" -Width 4096 -Encoding utf8
```

### SR/CR 1.9 - Strength of public key-based authentication

**Output:** `<HOST>_SR-CR-1.9_Schannel-Protocols-Ciphers.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.9_Schannel-Protocols-Ciphers.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.9_Machine-Cert-Key-Strength.csv`
```powershell
& { Get-ChildItem Cert:\LocalMachine\My | Select-Object Subject, Thumbprint, NotAfter, @{n='KeyAlgorithm';e={$_.PublicKey.Oid.FriendlyName}}, @{n='KeySize';e={ try { $_.PublicKey.Key.KeySize } catch { 'n/a' } }}, @{n='SignatureAlgorithm';e={$_.SignatureAlgorithm.FriendlyName}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.9_Machine-Cert-Key-Strength.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-1.9_DotNet-StrongCrypto.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319" /v SchUseStrongCrypto } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.9_DotNet-StrongCrypto.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.9_SmartCard-Readers.csv`
```powershell
& { Get-PnpDevice -Class SmartCardReader | Select-Object Status, FriendlyName, InstanceId } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.9_SmartCard-Readers.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 1.10 - Authenticator feedback

**Output:** `<HOST>_SR-CR-1.10_Logon-Last-User-Display.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v dontdisplaylastusername } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.10_Logon-Last-User-Display.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.10_Locked-User-Display.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v DontDisplayLockedUserId } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.10_Locked-User-Display.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.10_Password-Reveal-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\CredUI" /v DisablePasswordReveal } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.10_Password-Reveal-Policy.txt" -Width 4096 -Encoding utf8
```

### SR/CR 1.11 - Unsuccessful login attempts

**Output:** `<HOST>_SR-CR-1.11_Lockout-Policy-net-accounts.txt`
```powershell
& { net accounts } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.11_Lockout-Policy-net-accounts.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.11_Failed-Logons-4625-4740.csv`
```powershell
& { Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4740} -MaxEvents 500 | Select-Object TimeCreated, Id, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.11_Failed-Logons-4625-4740.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 1.12 - System use notification

**Output:** `<HOST>_SR-CR-1.12_Logon-Banner-Caption.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v legalnoticecaption } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.12_Logon-Banner-Caption.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-1.12_Logon-Banner-Text.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v legalnoticetext } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.12_Logon-Banner-Text.txt" -Width 4096 -Encoding utf8
```

### SR 1.13 - Access via untrusted networks

**Output:** `<HOST>_SR-1.13_RDP-Enabled.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-1.13_RDP-Enabled.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-1.13_RDP-NLA-SecurityLayer.txt`
```powershell
& { Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'" | Format-List TerminalName, UserAuthenticationRequired, SecurityLayer, MinEncryptionLevel } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-1.13_RDP-NLA-SecurityLayer.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-1.13_Remote-Access-Firewall-Scope.csv`
```powershell
& { Get-NetFirewallPortFilter | Where-Object { @($_.LocalPort) | Where-Object { $_ -in '22','3389','5900','5985','5986' } } | Get-NetFirewallRule | Select-Object Name, DisplayName, Enabled, Direction, Action, Profile, @{n='RemoteAddress';e={($_ | Get-NetFirewallAddressFilter).RemoteAddress -join ','}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-1.13_Remote-Access-Firewall-Scope.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-1.13_VPN-Connections.csv`
```powershell
& { Get-VpnConnection -AllUserConnection | Select-Object Name, ServerAddress, TunnelType, SplitTunneling, ConnectionStatus, @{n='AuthenticationMethod';e={$_.AuthenticationMethod -join ';'}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-1.13_VPN-Connections.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-1.13_Remote-Access-Services.csv`
```powershell
& { Get-Service | Where-Object { $_.Name -match 'TermService|sshd|WinRM|RemoteAccess|RemoteRegistry|vnc' -or $_.Name -match 'TeamViewer|AnyDesk|ScreenConnect|Splashtop|LogMeIn|RustDesk' } | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-1.13_Remote-Access-Services.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-1.13_Remote-Assistance.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance" /v fAllowToGetHelp } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-1.13_Remote-Assistance.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-1.13_OpenSSH-Server-Config.txt`
```powershell
& { Get-Content "$env:ProgramData\ssh\sshd_config" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-1.13_OpenSSH-Server-Config.txt" -Width 4096 -Encoding utf8
```

### CR 1.14 - Strength of symmetric key-based authentication

**Output:** `<HOST>_CR-1.14_Kerberos-Encryption-Types.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters" /v SupportedEncryptionTypes } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_CR-1.14_Kerberos-Encryption-Types.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_CR-1.14_LM-Compatibility-Level.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LmCompatibilityLevel } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_CR-1.14_LM-Compatibility-Level.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_CR-1.14_NTLM-Session-Security.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_CR-1.14_NTLM-Session-Security.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_CR-1.14_Kerberos-Tickets-Machine.txt`
```powershell
& { klist -li 0x3e7 } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_CR-1.14_Kerberos-Tickets-Machine.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_CR-1.14_Kerberos-Tickets-Collector.txt`
```powershell
& { klist } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_CR-1.14_Kerberos-Tickets-Collector.txt" -Width 4096 -Encoding utf8
```

## FR 2 - Use Control (UC)

### SR/CR 2.1 - Authorization enforcement

**Output:** `<HOST>_SR-CR-2.1_User-Rights-Export.inf`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-2.1_User-Rights-Export.inf"; secedit /export /cfg $f /areas USER_RIGHTS
```

**Output:** `<HOST>_SR-CR-2.1_UAC-Settings.txt`
```powershell
& { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' | Format-List EnableLUA, ConsentPromptBehaviorAdmin, ConsentPromptBehaviorUser, FilterAdministratorToken, EnableInstallerDetection, PromptOnSecureDesktop, LocalAccountTokenFilterPolicy } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.1_UAC-Settings.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.1_AppLocker-Effective-Policy.xml`
```powershell
& { Get-AppLockerPolicy -Effective -Xml } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.1_AppLocker-Effective-Policy.xml" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.1_AppLocker-AppID-Service.txt`
```powershell
& { Get-Service AppIDSvc | Format-List Name, Status, StartType } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.1_AppLocker-AppID-Service.txt" -Width 4096 -Encoding utf8
```

### SR/CR 2.2 - Wireless use control

**Output:** `<HOST>_SR-CR-2.2_WLAN-Settings.txt`
```powershell
& { netsh wlan show settings } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.2_WLAN-Settings.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.2_WLAN-Drivers.txt`
```powershell
& { netsh wlan show drivers } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.2_WLAN-Drivers.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.2_Wireless-Network-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Wireless\GPTWirelessPolicy" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.2_Wireless-Network-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.2_Mobile-Hotspot-Service.txt`
```powershell
& { Get-Service icssvc | Format-List Name, Status, StartType } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.2_Mobile-Hotspot-Service.txt" -Width 4096 -Encoding utf8
```

### SR 2.3 - Use control for portable & mobile devices

**Output:** `<HOST>_SR-2.3_Removable-Storage-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-2.3_Removable-Storage-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-2.3_USB-Storage-Driver-Start.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR" /v Start } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-2.3_USB-Storage-Driver-Start.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-2.3_Device-Install-Restrictions.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-2.3_Device-Install-Restrictions.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-2.3_Defender-Device-Control.txt`
```powershell
& { Get-MpComputerStatus | Format-List DeviceControl* } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-2.3_Defender-Device-Control.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-2.3_USB-Storage-History.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-2.3_USB-Storage-History.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-2.3_Portable-Devices.csv`
```powershell
& { Get-PnpDevice -Class DiskDrive, WPD, USB | Select-Object Status, Class, FriendlyName, InstanceId } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-2.3_Portable-Devices.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-2.3_USB-Hubs-WMI.csv`
```powershell
& { Get-WmiObject Win32_USBHub | Select-Object DeviceID, Name, Status } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-2.3_USB-Hubs-WMI.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-2.3_AutoRun-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoDriveTypeAutoRun } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-2.3_AutoRun-Policy.txt" -Width 4096 -Encoding utf8
```

### SR/HDR 2.4 - Mobile code

**Output:** `<HOST>_SR-HDR-2.4_WDAC-Policies-CiTool.txt`
```powershell
& { CiTool.exe --list-policies } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_WDAC-Policies-CiTool.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-HDR-2.4_Code-Integrity-Enforcement.txt`
```powershell
& { Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Format-List CodeIntegrityPolicyEnforcementStatus, UsermodeCodeIntegrityPolicyEnforcementStatus, SecurityServicesRunning, VirtualizationBasedSecurityStatus } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_Code-Integrity-Enforcement.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-HDR-2.4_AppLocker-Effective-Policy.xml`
```powershell
& { Get-AppLockerPolicy -Effective -Xml } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_AppLocker-Effective-Policy.xml" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-HDR-2.4_PowerShell-Execution-Policy.txt`
```powershell
& { Get-ExecutionPolicy -List } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_PowerShell-Execution-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-HDR-2.4_PowerShell-Language-Mode.txt`
```powershell
& { $ExecutionContext.SessionState.LanguageMode } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_PowerShell-Language-Mode.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-HDR-2.4_PowerShell-v2-Engine.txt`
```powershell
& { Get-WindowsOptionalFeature -Online | Where-Object FeatureName -like '*PowerShellV2*' | Format-Table FeatureName, State -AutoSize } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_PowerShell-v2-Engine.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-HDR-2.4_SmartScreen-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" /v EnableSmartScreen } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_SmartScreen-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-HDR-2.4_Windows-Script-Host.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings" /v Enabled } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_Windows-Script-Host.txt" -Width 4096 -Encoding utf8
```

### SR/CR 2.5 - Session lock

**Output:** `<HOST>_SR-CR-2.5_Machine-Inactivity-Limit.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v InactivityTimeoutSecs } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.5_Machine-Inactivity-Limit.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.5_ScreenSaver-Lock-Policy-User.txt`
```powershell
& { reg query "HKCU\Software\Policies\Microsoft\Windows\Control Panel\Desktop" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.5_ScreenSaver-Lock-Policy-User.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.5_Display-Timeout-Power-Scheme.txt`
```powershell
& { powercfg /query SCHEME_CURRENT SUB_VIDEO } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.5_Display-Timeout-Power-Scheme.txt" -Width 4096 -Encoding utf8
```

### SR/CR 2.6 - Remote session termination

**Output:** `<HOST>_SR-CR-2.6_RDS-Session-Time-Limits.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.6_RDS-Session-Time-Limits.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.6_Active-Sessions.txt`
```powershell
& { query session } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.6_Active-Sessions.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.6_Sessions-qwinsta.txt`
```powershell
& { qwinsta } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.6_Sessions-qwinsta.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.6_WinRM-Shell-Limits.txt`
```powershell
& { winrm get winrm/config/winrs } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.6_WinRM-Shell-Limits.txt" -Width 4096 -Encoding utf8
```

### SR/CR 2.7 - Concurrent session control

**Output:** `<HOST>_SR-CR-2.7_RDP-Single-Session.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fSingleSessionPerUser } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.7_RDP-Single-Session.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.7_RDS-Connection-Limit-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v MaxInstanceCount } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.7_RDS-Connection-Limit-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.7_WinRM-Service-Limits.txt`
```powershell
& { winrm get winrm/config/service } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.7_WinRM-Service-Limits.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.7_Logged-On-Users.txt`
```powershell
& { query user } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.7_Logged-On-Users.txt" -Width 4096 -Encoding utf8
```

### SR/CR 2.8 - Auditable events

**Output:** `<HOST>_SR-CR-2.8_Audit-Policy.txt`
```powershell
& { auditpol /get /category:* } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.8_Audit-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.8_Audit-Policy-Report.csv`
```powershell
& { auditpol /get /category:* /r } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.8_Audit-Policy-Report.csv" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.8_Audit-Subcategory-Override.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v SCENoApplyLegacyAuditPolicy } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.8_Audit-Subcategory-Override.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.8_Process-CmdLine-Auditing.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.8_Process-CmdLine-Auditing.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.8_PowerShell-Logging-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.8_PowerShell-Logging-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.8_Security-Event-ID-Counts.csv`
```powershell
& { Get-WinEvent -LogName Security -MaxEvents 5000 | Group-Object Id | Sort-Object Count -Descending | Select-Object @{n='EventId';e={$_.Name}}, Count } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-2.8_Security-Event-ID-Counts.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 2.9 - Audit storage capacity

**Output:** `<HOST>_SR-CR-2.9_Security-Log-Config.txt`
```powershell
& { wevtutil gl Security } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.9_Security-Log-Config.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.9_Event-Log-Sizes.csv`
```powershell
& { Get-WinEvent -ListLog Security, System, Application, 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue | Select-Object LogName, IsEnabled, LogMode, MaximumSizeInBytes, FileSize, RecordCount, IsLogFull, LogFilePath } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-2.9_Event-Log-Sizes.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-2.9_EventLog-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.9_EventLog-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.9_Security-Log-Warning-Level.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\Eventlog\Security" /v WarningLevel } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.9_Security-Log-Warning-Level.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.9_Fixed-Disk-Space.csv`
```powershell
& { Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID, VolumeName, FileSystem, Size, FreeSpace } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-2.9_Fixed-Disk-Space.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 2.10 - Response to audit processing failures

**Output:** `<HOST>_SR-CR-2.10_CrashOnAuditFail.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v CrashOnAuditFail } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.10_CrashOnAuditFail.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.10_Security-Log-Retention.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Security" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.10_Security-Log-Retention.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.10_Audit-Failure-Events.csv`
```powershell
& { Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1100,1101,1104,1105,1108} -MaxEvents 200 | Select-Object TimeCreated, Id, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-2.10_Audit-Failure-Events.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-2.10_EventLog-Service.txt`
```powershell
& { Get-Service EventLog | Format-List Name, Status, StartType } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.10_EventLog-Service.txt" -Width 4096 -Encoding utf8
```

### SR/CR 2.11 - Timestamps

**Output:** `<HOST>_SR-CR-2.11_W32Time-Status.txt`
```powershell
& { w32tm /query /status } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.11_W32Time-Status.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.11_W32Time-Configuration.txt`
```powershell
& { w32tm /query /configuration } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.11_W32Time-Configuration.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.11_W32Time-Source.txt`
```powershell
& { w32tm /query /source } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.11_W32Time-Source.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.11_W32Time-Peers.txt`
```powershell
& { w32tm /query /peers } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.11_W32Time-Peers.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.11_W32Time-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\W32Time" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.11_W32Time-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-2.11_Time-Zone.txt`
```powershell
& { Get-TimeZone | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.11_Time-Zone.txt" -Width 4096 -Encoding utf8
```

### SR/CR 2.12 - Non-repudiation

**Output:** `<HOST>_SR-CR-2.12_Attribution-Events.csv`
```powershell
& { Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4634,4648,4672,4688,4719,4720,4726,4728,4732,4738,4756} -MaxEvents 1000 | Select-Object TimeCreated, Id, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-2.12_Attribution-Events.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-2.12_Possible-Shared-Accounts.csv`
```powershell
& { Get-LocalUser | Where-Object { $_.Name -match 'admin|operator|engineer|user|scada|hmi|service|test|guest' } | Select-Object Name, Enabled, LastLogon, Description } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-2.12_Possible-Shared-Accounts.csv" -NoTypeInformation -Encoding UTF8
```

### HDR 2.13 - Use of physical diagnostic & test interfaces

**Output:** `<HOST>_HDR-2.13_Boot-Debug-Settings.txt`
```powershell
& { bcdedit /enum '{current}' } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-2.13_Boot-Debug-Settings.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-2.13_Boot-Manager-Settings.txt`
```powershell
& { bcdedit /enum '{bootmgr}' } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-2.13_Boot-Manager-Settings.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-2.13_Serial-COM-Ports.csv`
```powershell
& { Get-PnpDevice -Class Ports | Select-Object Status, FriendlyName, InstanceId } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-2.13_Serial-COM-Ports.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_HDR-2.13_Kernel-DMA-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-2.13_Kernel-DMA-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-2.13_USB-Storage-Driver-Start.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR" /v Start } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-2.13_USB-Storage-Driver-Start.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-2.13_Firmware-BIOS-Info.txt`
```powershell
& { Get-CimInstance Win32_BIOS | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-2.13_Firmware-BIOS-Info.txt" -Width 4096 -Encoding utf8
```

## FR 3 - System Integrity (SI)

### SR/CR 3.1 - Communication integrity

**Output:** `<HOST>_SR-CR-3.1_SMB-Server-Configuration.txt`
```powershell
& { Get-SmbServerConfiguration | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.1_SMB-Server-Configuration.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.1_SMB-Client-Configuration.txt`
```powershell
& { Get-SmbClientConfiguration | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.1_SMB-Client-Configuration.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.1_SMBv1-Feature.txt`
```powershell
& { Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol | Format-List FeatureName, State } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.1_SMBv1-Feature.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.1_SMB-Connections.txt`
```powershell
& { Get-SmbConnection | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.1_SMB-Connections.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.1_LDAP-Client-Signing.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\LDAP" /v LDAPClientIntegrity } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.1_LDAP-Client-Signing.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.1_LDAP-Server-Signing.txt [domain controller only]`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" /v LDAPServerIntegrity } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.1_LDAP-Server-Signing.txt" -Width 4096 -Encoding utf8
```

### SR/HDR 3.2 - Protection from malicious code

**Output:** `<HOST>_SR-HDR-3.2_Defender-Status.txt`
```powershell
& { Get-MpComputerStatus | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-3.2_Defender-Status.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-HDR-3.2_Defender-Preferences-ASR.txt`
```powershell
& { Get-MpPreference | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-3.2_Defender-Preferences-ASR.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-HDR-3.2_Defender-Threat-History.csv`
```powershell
& { Get-MpThreatDetection | Select-Object InitialDetectionTime, ThreatID, ActionSuccess, ProcessName, DomainUser, @{n='Resources';e={$_.Resources -join ';'}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-HDR-3.2_Defender-Threat-History.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-HDR-3.2_Registered-AV-Products.txt [Windows 11 only]`
```powershell
& { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | Format-List displayName, productState, pathToSignedProductExe } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-3.2_Registered-AV-Products.txt" -Width 4096 -Encoding utf8
```

### SR/CR 3.3 - Security functionality verification

**Output:** `<HOST>_SR-CR-3.3_Security-Services-State.csv`
```powershell
& { Get-Service WinDefend, mpssvc, BFE, EventLog, AppIDSvc, wscsvc, Sense, Sysmon, Sysmon64 -ErrorAction SilentlyContinue | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.3_Security-Services-State.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-3.3_GPO-Last-Applied.txt`
```powershell
& { gpresult /r /scope computer } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.3_GPO-Last-Applied.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.3_Defender-Protection-Health.txt`
```powershell
& { Get-MpComputerStatus | Format-List AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, NISEnabled, IsTamperProtected, AntivirusSignatureLastUpdated, QuickScanEndTime, FullScanEndTime } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.3_Defender-Protection-Health.txt" -Width 4096 -Encoding utf8
```

### SR/CR 3.4 - Software & information integrity

**Output:** `<HOST>_SR-CR-3.4_Secure-Boot-State.txt`
```powershell
& { Confirm-SecureBootUEFI } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.4_Secure-Boot-State.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.4_Device-Guard-HVCI.txt`
```powershell
& { Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.4_Device-Guard-HVCI.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.4_DeviceGuard-Registry.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.4_DeviceGuard-Registry.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.4_TPM-Status.txt`
```powershell
& { Get-Tpm | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.4_TPM-Status.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.4_Driver-Signing.csv`
```powershell
& { Get-CimInstance Win32_PnPSignedDriver | Select-Object DeviceName, DriverProviderName, DriverVersion, DriverDate, IsSigned, Signer, InfName } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.4_Driver-Signing.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-3.4_Component-Store-Health.txt`
```powershell
& { DISM /Online /Cleanup-Image /CheckHealth } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.4_Component-Store-Health.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.4_CodeIntegrity-Events.csv`
```powershell
& { Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 500 | Select-Object TimeCreated, Id, LevelDisplayName, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.4_CodeIntegrity-Events.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 3.5 - Input validation

**Output:** `<HOST>_SR-CR-3.5_Exploit-Protection-System.txt`
```powershell
& { Get-ProcessMitigation -System } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.5_Exploit-Protection-System.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.5_DEP-Policy.txt`
```powershell
& { Get-CimInstance Win32_OperatingSystem | Format-List DataExecutionPrevention_Available, DataExecutionPrevention_32BitApplications, DataExecutionPrevention_Drivers, DataExecutionPrevention_SupportPolicy } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.5_DEP-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.5_Exposed-Listening-TCP.csv`
```powershell
& { Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.5_Exposed-Listening-TCP.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 3.6 - Deterministic output

**Output:** `<HOST>_SR-CR-3.6_OS-Crash-Recovery-Behaviour.txt`
```powershell
& { Get-CimInstance Win32_OSRecoveryConfiguration | Format-List AutoReboot, DebugInfoType, WriteToSystemLog, SendAdminAlert, DebugFilePath } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.6_OS-Crash-Recovery-Behaviour.txt" -Width 4096 -Encoding utf8
```

### SR/CR 3.7 - Error handling

**Output:** `<HOST>_SR-CR-3.7_WER-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.7_WER-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.7_WER-Settings.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.7_WER-Settings.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.7_Crash-Dump-Settings.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.7_Crash-Dump-Settings.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.7_Crash-Dump-Files.csv`
```powershell
& { Get-ChildItem "$env:SystemRoot\Minidump", "$env:SystemRoot\MEMORY.DMP", "$env:ProgramData\Microsoft\Windows\WER\ReportArchive" -ErrorAction SilentlyContinue | Select-Object FullName, Length, LastWriteTime } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.7_Crash-Dump-Files.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-3.7_Application-Errors.csv`
```powershell
& { Get-WinEvent -FilterHashtable @{LogName='Application'; Level=1,2} -MaxEvents 500 | Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.7_Application-Errors.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 3.8 - Session integrity

**Output:** `<HOST>_SR-CR-3.8_RDP-Session-Security.txt`
```powershell
& { Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'" | Format-List TerminalName, SecurityLayer, MinEncryptionLevel, UserAuthenticationRequired } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.8_RDP-Session-Security.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.8_RDS-Encryption-Policy.txt`
```powershell
& { Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' | Format-List SecurityLayer, MinEncryptionLevel, fEncryptRPCTraffic, UserAuthentication } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.8_RDS-Encryption-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.8_WinRM-Service-Auth-Encryption.txt`
```powershell
& { winrm get winrm/config/service } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.8_WinRM-Service-Auth-Encryption.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.8_WinRM-Client-Auth-Encryption.txt`
```powershell
& { winrm get winrm/config/client } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.8_WinRM-Client-Auth-Encryption.txt" -Width 4096 -Encoding utf8
```

### SR/CR 3.9 - Protection of audit information

**Output:** `<HOST>_SR-CR-3.9_Audit-Log-User-Rights.inf`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-3.9_Audit-Log-User-Rights.inf"; secedit /export /cfg $f /areas USER_RIGHTS
```

**Output:** `<HOST>_SR-CR-3.9_Event-Log-Folder-ACL.txt`
```powershell
& { icacls "$env:SystemRoot\System32\winevt\Logs" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.9_Event-Log-Folder-ACL.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.9_Security-Channel-Access.txt`
```powershell
& { wevtutil gl Security } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.9_Security-Channel-Access.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-3.9_Security-Log-Cleared-1102.csv`
```powershell
& { Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102} -MaxEvents 100 | Select-Object TimeCreated, Id, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.9_Security-Log-Cleared-1102.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-3.9_System-Log-Cleared-104.csv`
```powershell
& { Get-WinEvent -FilterHashtable @{LogName='System'; Id=104} -MaxEvents 100 | Select-Object TimeCreated, Id, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.9_System-Log-Cleared-104.csv" -NoTypeInformation -Encoding UTF8
```

### HDR 3.10 - Support for updates

**Output:** `<HOST>_HDR-3.10_Installed-Updates.csv`
```powershell
& { Get-HotFix | Select-Object HotFixID, Description, InstalledOn, InstalledBy } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.10_Installed-Updates.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_HDR-3.10_OS-Build-UBR.txt`
```powershell
& { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Format-List ProductName, DisplayVersion, EditionID, InstallationType, CurrentBuild, UBR, ReleaseId } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.10_OS-Build-UBR.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.10_Windows-Update-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.10_Windows-Update-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.10_Update-Services.csv`
```powershell
& { Get-Service wuauserv, UsoSvc, BITS, TrustedInstaller | Select-Object Name, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.10_Update-Services.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_HDR-3.10_WindowsUpdate-Client-Events.csv`
```powershell
& { Get-WinEvent -LogName 'Microsoft-Windows-WindowsUpdateClient/Operational' -MaxEvents 300 | Select-Object TimeCreated, Id, LevelDisplayName, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.10_WindowsUpdate-Client-Events.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_HDR-3.10_Servicing-Packages.txt`
```powershell
& { DISM /Online /Get-Packages /Format:Table } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.10_Servicing-Packages.txt" -Width 4096 -Encoding utf8
```

### HDR 3.11 - Physical tamper resistance & detection

**Output:** `<HOST>_HDR-3.11_BitLocker-Status.txt`
```powershell
& { manage-bde -status } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.11_BitLocker-Status.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.11_BitLocker-Volumes.csv`
```powershell
& { Get-BitLockerVolume | Select-Object MountPoint, VolumeType, VolumeStatus, ProtectionStatus, EncryptionMethod, EncryptionPercentage, LockStatus, @{n='KeyProtectorTypes';e={($_.KeyProtector.KeyProtectorType) -join ';'}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.11_BitLocker-Volumes.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_HDR-3.11_TPM-Device-Information.txt`
```powershell
& { tpmtool getdeviceinformation } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.11_TPM-Device-Information.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.11_System-Information-Report.txt`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_HDR-3.11_System-Information-Report.txt"; Start-Process -FilePath msinfo32.exe -ArgumentList "/report `"$f`"" -Wait
```

**Output:** `<HOST>_HDR-3.11_Chassis-Enclosure.txt`
```powershell
& { Get-CimInstance Win32_SystemEnclosure | Format-List Manufacturer, ChassisTypes, SerialNumber, SMBIOSAssetTag, SecurityStatus, LockPresent } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.11_Chassis-Enclosure.txt" -Width 4096 -Encoding utf8
```

### HDR 3.12 - Provisioning product supplier roots of trust

**Output:** `<HOST>_HDR-3.12_Secure-Boot-Enabled.txt`
```powershell
& { Confirm-SecureBootUEFI } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.12_Secure-Boot-Enabled.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.12_SecureBoot-db-Windows-UEFI-CA-2023.txt`
```powershell
& { [System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI -Name db).Bytes) -match 'Windows UEFI CA 2023' } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.12_SecureBoot-db-Windows-UEFI-CA-2023.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.12_SecureBoot-KEK-2023-CA.txt`
```powershell
& { [System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI -Name KEK).Bytes) -match 'Microsoft Corporation KEK 2K CA 2023' } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.12_SecureBoot-KEK-2023-CA.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.12_SecureBoot-PK-PKfail-Test.txt`
```powershell
& { [System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI -Name PK).Bytes) -match 'DO NOT TRUST|DO NOT SHIP' } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.12_SecureBoot-PK-PKfail-Test.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.12_SecureBoot-Servicing-Registry.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.12_SecureBoot-Servicing-Registry.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.12_SecureBoot-db-Export.bin`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_HDR-3.12_SecureBoot-db-Export.bin"; Get-SecureBootUEFI -Name db -OutputFilePath $f
```

**Output:** `<HOST>_HDR-3.12_SecureBoot-dbx-Export.bin`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_HDR-3.12_SecureBoot-dbx-Export.bin"; Get-SecureBootUEFI -Name dbx -OutputFilePath $f
```

### HDR 3.13 - Provisioning asset owner roots of trust

**Output:** `<HOST>_HDR-3.13_Trusted-Root-CAs.csv`
```powershell
& { Get-ChildItem Cert:\LocalMachine\Root | Select-Object Subject, Issuer, Thumbprint, NotBefore, NotAfter } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.13_Trusted-Root-CAs.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_HDR-3.13_Intermediate-CAs.csv`
```powershell
& { Get-ChildItem Cert:\LocalMachine\CA | Select-Object Subject, Issuer, Thumbprint, NotAfter } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.13_Intermediate-CAs.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_HDR-3.13_Enterprise-NTAuth-Store.txt`
```powershell
& { certutil -enterprise -store NTAuth } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.13_Enterprise-NTAuth-Store.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.13_WDAC-Signed-Policies.txt`
```powershell
& { CiTool.exe --list-policies } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.13_WDAC-Signed-Policies.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.13_SecureBoot-PK-Export.bin`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_HDR-3.13_SecureBoot-PK-Export.bin"; Get-SecureBootUEFI -Name PK -OutputFilePath $f
```

**Output:** `<HOST>_HDR-3.13_SecureBoot-KEK-Export.bin`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_HDR-3.13_SecureBoot-KEK-Export.bin"; Get-SecureBootUEFI -Name KEK -OutputFilePath $f
```

### HDR 3.14 - Integrity of the boot process

**Output:** `<HOST>_HDR-3.14_Secure-Boot-Enabled.txt`
```powershell
& { Confirm-SecureBootUEFI } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.14_Secure-Boot-Enabled.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.14_Boot-Integrity-Flags.txt`
```powershell
& { bcdedit /enum '{current}' } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.14_Boot-Integrity-Flags.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.14_Measured-Boot-Logs.csv`
```powershell
& { Get-ChildItem "$env:SystemRoot\Logs\MeasuredBoot" | Select-Object Name, Length, LastWriteTime } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.14_Measured-Boot-Logs.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_HDR-3.14_Early-Launch-AntiMalware-Policy.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Policies\EarlyLaunch" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.14_Early-Launch-AntiMalware-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_HDR-3.14_Firmware-Type.txt`
```powershell
& { Get-ComputerInfo -Property BiosFirmwareType, BiosSMBIOSBIOSVersion, BiosReleaseDate | Format-List } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.14_Firmware-Type.txt" -Width 4096 -Encoding utf8
```

## FR 4 - Data Confidentiality (DC)

### SR/CR 4.1 - Information confidentiality

**Output:** `<HOST>_SR-CR-4.1_BitLocker-Encryption-Status.txt`
```powershell
& { manage-bde -status } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.1_BitLocker-Encryption-Status.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-4.1_BitLocker-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\FVE" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.1_BitLocker-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-4.1_SMB-Shares.csv`
```powershell
& { Get-SmbShare | Select-Object Name, Path, Description, EncryptData, FolderEnumerationMode, CurrentUsers } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-4.1_SMB-Shares.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-4.1_SMB-Share-Permissions.csv`
```powershell
& { Get-SmbShare | Get-SmbShareAccess | Select-Object Name, AccountName, AccessControlType, AccessRight } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-4.1_SMB-Share-Permissions.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-4.1_SMB-Encryption-Setting.txt`
```powershell
& { Get-SmbServerConfiguration | Format-List EncryptData, RejectUnencryptedAccess } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.1_SMB-Encryption-Setting.txt" -Width 4096 -Encoding utf8
```

### SR/CR 4.2 - Information persistence

**Output:** `<HOST>_SR-CR-4.2_Clear-PageFile-At-Shutdown.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v ClearPageFileAtShutdown } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.2_Clear-PageFile-At-Shutdown.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-4.2_Sleep-Hibernate-States.txt`
```powershell
& { powercfg /a } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.2_Sleep-Hibernate-States.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-4.2_Cached-Logons-Count.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v CachedLogonsCount } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.2_Cached-Logons-Count.txt" -Width 4096 -Encoding utf8
```

### SR/CR 4.3 - Use of cryptography

**Output:** `<HOST>_SR-CR-4.3_TLS-Cipher-Suites.txt`
```powershell
& { Get-TlsCipherSuite | Format-Table Name, Exchange, Cipher, CipherLength, Hash -AutoSize } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.3_TLS-Cipher-Suites.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-4.3_TLS-ECC-Curves.txt`
```powershell
& { Get-TlsEccCurve } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.3_TLS-ECC-Curves.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-4.3_Cipher-Suite-Order-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.3_Cipher-Suite-Order-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-4.3_FIPS-Mode.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy" /v Enabled } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.3_FIPS-Mode.txt" -Width 4096 -Encoding utf8
```

## FR 5 - Restricted Data Flow (RDF)

### SR/CR 5.1 - Network segmentation

**Output:** `<HOST>_SR-CR-5.1_Firewall-Profiles.txt`
```powershell
& { Get-NetFirewallProfile | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-5.1_Firewall-Profiles.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-5.1_Firewall-Rules.csv`
```powershell
& { Get-NetFirewallRule | Select-Object Name, DisplayName, Enabled, Profile, Direction, Action, PolicyStoreSourceType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-5.1_Firewall-Rules.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-5.1_Firewall-All-Profiles-netsh.txt`
```powershell
& { netsh advfirewall show allprofiles } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-5.1_Firewall-All-Profiles-netsh.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-5.1_Firewall-Rules-Verbose.txt`
```powershell
& { netsh advfirewall firewall show rule name=all verbose } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-5.1_Firewall-Rules-Verbose.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-5.1_IP-Configuration.txt`
```powershell
& { ipconfig /all } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-5.1_IP-Configuration.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-5.1_Routing-Table.txt`
```powershell
& { route print } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-5.1_Routing-Table.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-5.1_ARP-Neighbors.txt`
```powershell
& { arp -a } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-5.1_ARP-Neighbors.txt" -Width 4096 -Encoding utf8
```

### SR 5.2 - Zone boundary protection

**Output:** `<HOST>_SR-5.2_IP-Forwarding-Interfaces.csv`
```powershell
& { Get-NetIPInterface | Select-Object ifIndex, InterfaceAlias, AddressFamily, Forwarding, ConnectionState, Dhcp } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.2_IP-Forwarding-Interfaces.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-5.2_IP-Enable-Router.txt`
```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" /v IPEnableRouter } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-5.2_IP-Enable-Router.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-5.2_Routing-ICS-Services.csv`
```powershell
& { Get-Service RemoteAccess, SharedAccess -ErrorAction SilentlyContinue | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.2_Routing-ICS-Services.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-5.2_Network-Bridge-Adapters.csv`
```powershell
& { Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -match 'Bridge' } | Select-Object Name, InterfaceDescription, Status } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.2_Network-Bridge-Adapters.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-5.2_WinHTTP-Proxy.txt`
```powershell
& { netsh winhttp show proxy } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-5.2_WinHTTP-Proxy.txt" -Width 4096 -Encoding utf8
```

### SR 5.3 - General-purpose person-to-person comms restrictions

**Output:** `<HOST>_SR-5.3_P2P-Messaging-Software.csv`
```powershell
& { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.DisplayName -match 'Outlook|Thunderbird|Teams|Skype|Slack|Zoom|WhatsApp|Telegram' -or $_.DisplayName -match 'Discord|Signal|Webex|Chrome|Firefox|Edge|Opera|Brave' } | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.3_P2P-Messaging-Software.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-5.3_P2P-Messaging-Store-Apps.csv`
```powershell
& { Get-AppxPackage -AllUsers | Where-Object { $_.Name -match 'Teams|Skype|WhatsApp|Outlook|communicationsapps|Zoom|Telegram|Discord|Signal' } | Select-Object Name, Version, Publisher } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.3_P2P-Messaging-Store-Apps.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-5.3_P2P-Messaging-Processes.csv`
```powershell
& { Get-Process | Where-Object { $_.ProcessName -match 'outlook|thunderbird|teams|skype|slack|zoom|whatsapp|telegram' -or $_.ProcessName -match 'discord|signal|chrome|firefox|msedge|opera|brave' } | Select-Object ProcessName, Id, Path } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.3_P2P-Messaging-Processes.csv" -NoTypeInformation -Encoding UTF8
```

### SR 5.4 - Application partitioning

**Output:** `<HOST>_SR-5.4_Virtualization-Partitioning.txt`
```powershell
& { Get-CimInstance Win32_ComputerSystem | Format-List Manufacturer, Model, HypervisorPresent } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-5.4_Virtualization-Partitioning.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-5.4_Process-Owners.csv`
```powershell
& { Get-Process -IncludeUserName | Select-Object ProcessName, Id, UserName, Path } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.4_Process-Owners.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-5.4_Installed-Server-Roles.csv [Windows Server only]`
```powershell
& { Get-WindowsFeature | Where-Object Installed | Select-Object Name, DisplayName, FeatureType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.4_Installed-Server-Roles.csv" -NoTypeInformation -Encoding UTF8
```

## FR 6 - Timely Response to Events (TRE)

### SR/CR 6.1 - Audit log accessibility

**Output:** `<HOST>_SR-CR-6.1_Security-Log.evtx`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-6.1_Security-Log.evtx"; wevtutil epl Security $f /ow:true
```

**Output:** `<HOST>_SR-CR-6.1_System-Log.evtx`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-6.1_System-Log.evtx"; wevtutil epl System $f /ow:true
```

**Output:** `<HOST>_SR-CR-6.1_Application-Log.evtx`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-6.1_Application-Log.evtx"; wevtutil epl Application $f /ow:true
```

**Output:** `<HOST>_SR-CR-6.1_Log-Inventory.csv`
```powershell
& { Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Where-Object { $_.RecordCount -gt 0 } | Select-Object LogName, IsEnabled, LogMode, RecordCount, FileSize, MaximumSizeInBytes, LastWriteTime } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-6.1_Log-Inventory.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 6.2 - Continuous monitoring

**Output:** `<HOST>_SR-CR-6.2_Event-Forwarding-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-6.2_Event-Forwarding-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-6.2_Monitoring-Agent-Services.csv`
```powershell
& { Get-Service | Where-Object { $_.Name -match 'Sysmon|Sense|WinDefend|Wecsvc|WinRM' -or $_.DisplayName -match 'forward|agent|monitor|log collector' } | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-6.2_Monitoring-Agent-Services.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-6.2_Defender-Endpoint-Onboarding.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status" /v OnboardingState } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-6.2_Defender-Endpoint-Onboarding.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-6.2_Sysmon-Recent-Events.csv`
```powershell
& { Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 200 | Select-Object TimeCreated, Id, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-6.2_Sysmon-Recent-Events.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-6.2_WEF-Collector-Subscriptions.txt [Windows Server only]`
```powershell
& { wecutil es } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-6.2_WEF-Collector-Subscriptions.txt" -Width 4096 -Encoding utf8
```

## FR 7 - Resource Availability (RA)

### SR/CR 7.1 - Denial of service protection

**Output:** `<HOST>_SR-CR-7.1_Listening-TCP-Ports.csv`
```powershell
& { Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.1_Listening-TCP-Ports.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.1_Listening-UDP-Ports.csv`
```powershell
& { Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.1_Listening-UDP-Ports.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.1_TCP-Global-Settings.txt`
```powershell
& { netsh int tcp show global } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.1_TCP-Global-Settings.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.1_Firewall-Profiles.txt`
```powershell
& { Get-NetFirewallProfile | Format-List Name, Enabled, DefaultInboundAction, DefaultOutboundAction } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.1_Firewall-Profiles.txt" -Width 4096 -Encoding utf8
```

### SR/CR 7.2 - Resource management

**Output:** `<HOST>_SR-CR-7.2_Memory-Capacity.txt`
```powershell
& { Get-CimInstance Win32_OperatingSystem | Format-List TotalVisibleMemorySize, FreePhysicalMemory, TotalVirtualMemorySize, FreeVirtualMemory, LastBootUpTime } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.2_Memory-Capacity.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.2_CPU-Load.txt`
```powershell
& { Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" | Format-List PercentProcessorTime, PercentPrivilegedTime, PercentInterruptTime } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.2_CPU-Load.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.2_Top-Processes.csv`
```powershell
& { Get-Process | Sort-Object CPU -Descending | Select-Object -First 25 ProcessName, Id, CPU, WorkingSet64, Handles } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.2_Top-Processes.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.2_Disk-Space.csv`
```powershell
& { Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID, Size, FreeSpace } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.2_Disk-Space.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.2_PageFile-Usage.txt`
```powershell
& { Get-CimInstance Win32_PageFileUsage | Format-List Name, AllocatedBaseSize, CurrentUsage, PeakUsage } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.2_PageFile-Usage.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.2_Disk-Quotas-C.txt`
```powershell
& { fsutil quota query C: } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.2_Disk-Quotas-C.txt" -Width 4096 -Encoding utf8
```

### SR/CR 7.3 - Control system backup

**Output:** `<HOST>_SR-CR-7.3_Windows-Backup-Versions.txt`
```powershell
& { wbadmin get versions } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.3_Windows-Backup-Versions.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.3_Shadow-Copies.txt`
```powershell
& { vssadmin list shadows } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.3_Shadow-Copies.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.3_VSS-Writers.txt`
```powershell
& { vssadmin list writers } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.3_VSS-Writers.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.3_System-Restore-Points.csv [Windows 11 only]`
```powershell
& { Get-ComputerRestorePoint | Select-Object CreationTime, Description, SequenceNumber, RestorePointType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.3_System-Restore-Points.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.3_Windows-Server-Backup-Policy.txt [Windows Server only]`
```powershell
& { Get-WBPolicy | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.3_Windows-Server-Backup-Policy.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.3_Backup-Software-Services.csv`
```powershell
& { Get-Service | Where-Object { $_.DisplayName -match 'Backup|Veeam|Acronis|Macrium|Commvault|Veritas|Arcserve' } | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.3_Backup-Software-Services.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.3_Backup-Events.csv`
```powershell
& { Get-WinEvent -LogName 'Microsoft-Windows-Backup' -MaxEvents 100 | Select-Object TimeCreated, Id, LevelDisplayName, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.3_Backup-Events.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 7.4 - Control system recovery & reconstitution

**Output:** `<HOST>_SR-CR-7.4_Recovery-Environment.txt`
```powershell
& { reagentc /info } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.4_Recovery-Environment.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.4_Shadow-Storage.txt`
```powershell
& { vssadmin list shadowstorage } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.4_Shadow-Storage.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.4_Boot-Recovery-Entries.txt`
```powershell
& { bcdedit /enum all } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.4_Boot-Recovery-Entries.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.4_Restart-Recovery-Events.csv`
```powershell
& { Get-WinEvent -FilterHashtable @{LogName='System'; Id=41,1074,6005,6006,6008} -MaxEvents 100 | Select-Object TimeCreated, Id, ProviderName, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.4_Restart-Recovery-Events.csv" -NoTypeInformation -Encoding UTF8
```

### SR 7.5 - Emergency power

**Output:** `<HOST>_SR-7.5_Power-Sleep-States.txt`
```powershell
& { powercfg /a } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-7.5_Power-Sleep-States.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-7.5_Active-Power-Scheme.txt`
```powershell
& { powercfg /getactivescheme } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-7.5_Active-Power-Scheme.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-7.5_Battery-UPS-Devices.txt`
```powershell
& { Get-CimInstance Win32_Battery | Format-List Name, DeviceID, BatteryStatus, EstimatedChargeRemaining, EstimatedRunTime } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-7.5_Battery-UPS-Devices.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-7.5_UPS-Software-Services.csv`
```powershell
& { Get-Service | Where-Object { $_.DisplayName -match 'UPS|PowerChute|PowerPanel|Intelligent Power' } | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-7.5_UPS-Software-Services.csv" -NoTypeInformation -Encoding UTF8
```

### SR/CR 7.6 - Network & security configuration settings

**Output:** `<HOST>_SR-CR-7.6_GPResult-Computer.html`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-7.6_GPResult-Computer.html"; gpresult /scope computer /h $f /f
```

**Output:** `<HOST>_SR-CR-7.6_GPResult-Report.html`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-7.6_GPResult-Report.html"; gpresult /h $f /f
```

**Output:** `<HOST>_SR-CR-7.6_Full-Security-Template.inf`
```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-7.6_Full-Security-Template.inf"; secedit /export /cfg $f
```

**Output:** `<HOST>_SR-CR-7.6_Audit-Policy-Report.csv`
```powershell
& { auditpol /get /category:* /r } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.6_Audit-Policy-Report.csv" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.6_Firewall-Policy-Summary.txt`
```powershell
& { netsh advfirewall show allprofiles } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.6_Firewall-Policy-Summary.txt" -Width 4096 -Encoding utf8
```

### SR/CR 7.7 - Least functionality

**Output:** `<HOST>_SR-CR-7.7_Enabled-Optional-Features.csv`
```powershell
& { Get-WindowsOptionalFeature -Online | Where-Object State -eq 'Enabled' | Select-Object FeatureName, State } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_Enabled-Optional-Features.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.7_Installed-Server-Features.csv [Windows Server only]`
```powershell
& { Get-WindowsFeature | Where-Object Installed | Select-Object Name, DisplayName, FeatureType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_Installed-Server-Features.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.7_Services-All.csv`
```powershell
& { Get-Service | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_Services-All.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.7_Netstat-Connections.txt`
```powershell
& { netstat -ano } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.7_Netstat-Connections.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.7_Listening-TCP-Ports.csv`
```powershell
& { Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_Listening-TCP-Ports.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.7_Startup-Commands.csv`
```powershell
& { Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_Startup-Commands.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.7_Adapter-Protocol-Bindings.csv`
```powershell
& { Get-NetAdapterBinding | Where-Object Enabled | Select-Object Name, DisplayName, ComponentID } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_Adapter-Protocol-Bindings.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.7_NetBIOS-Over-TCPIP.csv`
```powershell
& { Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | Select-Object Description, TcpipNetbiosOptions, @{n='IPAddress';e={$_.IPAddress -join ';'}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_NetBIOS-Over-TCPIP.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.7_LLMNR-Policy.txt`
```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" /v EnableMulticast } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.7_LLMNR-Policy.txt" -Width 4096 -Encoding utf8
```

### SR/CR 7.8 - Component inventory

**Output:** `<HOST>_SR-CR-7.8_SystemInfo.txt`
```powershell
& { systeminfo } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.8_SystemInfo.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.8_Computer-Info.txt`
```powershell
& { Get-ComputerInfo } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.8_Computer-Info.txt" -Width 4096 -Encoding utf8
```

**Output:** `<HOST>_SR-CR-7.8_Installed-Software.csv`
```powershell
& { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.8_Installed-Software.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.8_Installed-Store-Apps.csv`
```powershell
& { Get-AppxPackage -AllUsers | Select-Object Name, Version, Publisher, Architecture } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.8_Installed-Store-Apps.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.8_Installed-Packages.csv`
```powershell
& { Get-Package -ProviderName Programs, msi | Select-Object Name, Version, ProviderName, Source } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.8_Installed-Packages.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.8_Hotfix-Inventory.csv`
```powershell
& { Get-HotFix | Select-Object HotFixID, Description, InstalledOn, InstalledBy } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.8_Hotfix-Inventory.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.8_Hardware-Devices.csv`
```powershell
& { Get-PnpDevice -PresentOnly | Select-Object Class, FriendlyName, Manufacturer, Status, InstanceId } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.8_Hardware-Devices.csv" -NoTypeInformation -Encoding UTF8
```

**Output:** `<HOST>_SR-CR-7.8_Processor-Info.txt`
```powershell
& { Get-CimInstance Win32_Processor | Format-List Name, Manufacturer, NumberOfCores, NumberOfLogicalProcessors } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.8_Processor-Info.txt" -Width 4096 -Encoding utf8
```

## Run all commands together (batch)

Copy every line of the block below (from the first # line to Stop-Transcript) and paste it into the administrator PowerShell window in one go. PowerShell runs the lines one after another; a line that fails writes its error into its own file and the rest continue. It runs every command above except the Active Directory ones. To use another folder, change the Set-Location line and remove the # at its start. A full run takes several minutes (msinfo32, gpresult and the event-log exports are the slowest).

# ---- ISA/IEC 62443-3-3 / 4-2 SL-3 Windows evidence - all checklist commands (read-only). Paste into an elevated Windows PowerShell. ----

# Set-Location "D:\Evidence\Site1\WS01"

```powershell
Start-Transcript -Path ".\${env:COMPUTERNAME}_00_Transcript.txt" -Append
& { "Collected: $(Get-Date -Format o)"; "Host: $env:COMPUTERNAME"; "Collector: $(whoami)"; "Folder: $PWD"; whoami /all } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_00_Collection-Info.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 1.1 Human user identification & authentication ----

```powershell
& { Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordLastSet, PasswordExpires, UserMayChangePassword, LastLogon, PrincipalSource, SID, Description } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.1_Local-User-Accounts.csv" -NoTypeInformation -Encoding UTF8
& { Get-LocalUser | Where-Object { $_.SID -like 'S-1-5-21-*-501' } | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Guest-Builtin-Account.txt" -Width 4096 -Encoding utf8
& { net user guest } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Guest-net-user.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Winlogon-AutoAdminLogon.txt" -Width 4096 -Encoding utf8
& { whoami /groups } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Collector-Groups.txt" -Width 4096 -Encoding utf8
& { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' | Select-Object AutoAdminLogon, ForceAutoLogon, DefaultUserName, DefaultDomainName, CachedLogonsCount, @{n='DefaultPasswordPresent';e={[bool]$_.DefaultPassword}} | Format-List } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Winlogon-AutoLogon.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Logon-Policy-System.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LimitBlankPasswordUse } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Blank-Password-Limit.txt" -Width 4096 -Encoding utf8
& { query user } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.1_Logged-On-Users.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 1.2 Software process & device identification & authentication ----

```powershell
& { Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.2_Service-RunAs-Accounts.csv" -NoTypeInformation -Encoding UTF8
& { Get-ScheduledTask | Select-Object TaskPath, TaskName, State, @{n='RunAs';e={$_.Principal.UserId}}, @{n='GroupId';e={$_.Principal.GroupId}}, @{n='LogonType';e={$_.Principal.LogonType}}, @{n='RunLevel';e={$_.Principal.RunLevel}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.2_ScheduledTask-RunAs.csv" -NoTypeInformation -Encoding UTF8
& { Get-CimInstance Win32_ComputerSystem | Format-List Name, DNSHostName, Domain, PartOfDomain, DomainRole, Workgroup } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.2_Machine-Domain-Identity.txt" -Width 4096 -Encoding utf8
& { dsregcmd /status } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.2_Entra-AD-Join-Status.txt" -Width 4096 -Encoding utf8
& { netsh lan show interfaces } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.2_Wired-8021X-Status.txt" -Width 4096 -Encoding utf8
& { Get-NetIPsecRule -PolicyStore ActiveStore | Select-Object Name, DisplayName, Enabled, Mode, InboundSecurity, OutboundSecurity, Phase1AuthSet, Phase2AuthSet, PolicyStoreSourceType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.2_IPsec-Rules-Active.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 1.3 Account management ----

```powershell
& { net localgroup administrators } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.3_Local-Administrators.txt" -Width 4096 -Encoding utf8
& { Get-LocalGroup | ForEach-Object { $g = $_.Name; Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue | Select-Object @{n='Group';e={$g}}, Name, ObjectClass, PrincipalSource, SID } } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.3_Local-Group-Members.csv" -NoTypeInformation -Encoding UTF8
& { Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, AccountExpires, Description, SID } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.3_Local-Users-Lifecycle.csv" -NoTypeInformation -Encoding UTF8
& { 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config', 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' | ForEach-Object { '== ' + $_; if (Test-Path $_) { Get-ItemProperty $_ | Format-List * } else { 'not present' } } } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.3_LAPS-Policy.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 1.4 Identifier management ----

```powershell
& { Get-LocalUser | Where-Object { $_.SID -match '-(500|501|503|504)$' } | Format-List Name, Enabled, SID, Description, LastLogon } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.4_Builtin-Accounts-500-501-503-504.txt" -Width 4096 -Encoding utf8
& { Get-LocalUser | Select-Object Name, FullName, SID, Enabled, PrincipalSource } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.4_Local-Identifiers-SID.csv" -NoTypeInformation -Encoding UTF8
& { net user } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.4_Local-User-Names.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 1.5 Authenticator management ----

```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-1.5_Security-Policy-Export.inf"; secedit /export /cfg $f /areas SECURITYPOLICY
& { Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.5_Credential-Guard-VBS.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.5_LSA-Protection.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v UseLogonCredential } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.5_WDigest-Cleartext-Setting.txt" -Width 4096 -Encoding utf8
& { cmdkey /list } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.5_Stored-Credential-Names.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\PassportForWork" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.5_WHfB-Policy.txt" -Width 4096 -Encoding utf8
```

# ---- SR 1.6 Wireless access management ----

```powershell
& { Get-NetAdapter -IncludeHidden | Select-Object Name, InterfaceDescription, MediaType, PhysicalMediaType, Status, MacAddress, LinkSpeed, HardwareInterface } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-1.6_Network-Adapters.csv" -NoTypeInformation -Encoding UTF8
& { netsh wlan show interfaces } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-1.6_WLAN-Interfaces.txt" -Width 4096 -Encoding utf8
& { netsh wlan show profiles } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-1.6_WLAN-Profiles.txt" -Width 4096 -Encoding utf8
& { Get-PnpDevice -Class Bluetooth | Select-Object Status, FriendlyName, InstanceId } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-1.6_Bluetooth-Devices.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 1.7 Strength of password-based authentication ----

```powershell
& { net accounts } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.7_Password-Policy-net-accounts.txt" -Width 4096 -Encoding utf8
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-1.7_Password-Policy-Export.inf"; secedit /export /cfg $f /areas SECURITYPOLICY
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\SAM" /v RelaxMinimumPasswordLengthLimits } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.7_Password-Length-Limits.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 1.8 Public key infrastructure (PKI) certificates ----

```powershell
& { Get-ChildItem Cert:\LocalMachine\My | Select-Object Subject, Issuer, Thumbprint, NotBefore, NotAfter, HasPrivateKey, @{n='SelfSigned';e={$_.Subject -eq $_.Issuer}}, @{n='EKU';e={($_.EnhancedKeyUsageList.FriendlyName) -join ';'}}, @{n='DNSNames';e={($_.DnsNameList.Unicode) -join ';'}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.8_Machine-Certificates.csv" -NoTypeInformation -Encoding UTF8
& { Get-ChildItem 'Cert:\LocalMachine\Remote Desktop' | Format-List Subject, Issuer, Thumbprint, NotAfter } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.8_Remote-Desktop-Certificate.txt" -Width 4096 -Encoding utf8
& { Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'" | Format-List TerminalName, SSLCertificateSHA1Hash, SecurityLayer, MinEncryptionLevel, UserAuthenticationRequired } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.8_RDP-TLS-Settings.txt" -Width 4096 -Encoding utf8
& { winrm enumerate winrm/config/listener } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.8_WinRM-Listeners.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.8_Cert-AutoEnrollment-Policy.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 1.9 Strength of public key-based authentication ----

```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.9_Schannel-Protocols-Ciphers.txt" -Width 4096 -Encoding utf8
& { Get-ChildItem Cert:\LocalMachine\My | Select-Object Subject, Thumbprint, NotAfter, @{n='KeyAlgorithm';e={$_.PublicKey.Oid.FriendlyName}}, @{n='KeySize';e={ try { $_.PublicKey.Key.KeySize } catch { 'n/a' } }}, @{n='SignatureAlgorithm';e={$_.SignatureAlgorithm.FriendlyName}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.9_Machine-Cert-Key-Strength.csv" -NoTypeInformation -Encoding UTF8
& { reg query "HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319" /v SchUseStrongCrypto } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.9_DotNet-StrongCrypto.txt" -Width 4096 -Encoding utf8
& { Get-PnpDevice -Class SmartCardReader | Select-Object Status, FriendlyName, InstanceId } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.9_SmartCard-Readers.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 1.10 Authenticator feedback ----

```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v dontdisplaylastusername } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.10_Logon-Last-User-Display.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v DontDisplayLockedUserId } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.10_Locked-User-Display.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\CredUI" /v DisablePasswordReveal } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.10_Password-Reveal-Policy.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 1.11 Unsuccessful login attempts ----

```powershell
& { net accounts } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.11_Lockout-Policy-net-accounts.txt" -Width 4096 -Encoding utf8
& { Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4740} -MaxEvents 500 | Select-Object TimeCreated, Id, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.11_Failed-Logons-4625-4740.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 1.12 System use notification ----

```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v legalnoticecaption } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.12_Logon-Banner-Caption.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v legalnoticetext } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.12_Logon-Banner-Text.txt" -Width 4096 -Encoding utf8
```

# ---- SR 1.13 Access via untrusted networks ----

```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-1.13_RDP-Enabled.txt" -Width 4096 -Encoding utf8
& { Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'" | Format-List TerminalName, UserAuthenticationRequired, SecurityLayer, MinEncryptionLevel } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-1.13_RDP-NLA-SecurityLayer.txt" -Width 4096 -Encoding utf8
& { Get-NetFirewallPortFilter | Where-Object { @($_.LocalPort) | Where-Object { $_ -in '22','3389','5900','5985','5986' } } | Get-NetFirewallRule | Select-Object Name, DisplayName, Enabled, Direction, Action, Profile, @{n='RemoteAddress';e={($_ | Get-NetFirewallAddressFilter).RemoteAddress -join ','}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-1.13_Remote-Access-Firewall-Scope.csv" -NoTypeInformation -Encoding UTF8
& { Get-VpnConnection -AllUserConnection | Select-Object Name, ServerAddress, TunnelType, SplitTunneling, ConnectionStatus, @{n='AuthenticationMethod';e={$_.AuthenticationMethod -join ';'}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-1.13_VPN-Connections.csv" -NoTypeInformation -Encoding UTF8
& { Get-Service | Where-Object { $_.Name -match 'TermService|sshd|WinRM|RemoteAccess|RemoteRegistry|vnc' -or $_.Name -match 'TeamViewer|AnyDesk|ScreenConnect|Splashtop|LogMeIn|RustDesk' } | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-1.13_Remote-Access-Services.csv" -NoTypeInformation -Encoding UTF8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance" /v fAllowToGetHelp } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-1.13_Remote-Assistance.txt" -Width 4096 -Encoding utf8
& { Get-Content "$env:ProgramData\ssh\sshd_config" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-1.13_OpenSSH-Server-Config.txt" -Width 4096 -Encoding utf8
```

# ---- CR 1.14 Strength of symmetric key-based authentication ----

```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters" /v SupportedEncryptionTypes } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_CR-1.14_Kerberos-Encryption-Types.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LmCompatibilityLevel } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_CR-1.14_LM-Compatibility-Level.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_CR-1.14_NTLM-Session-Security.txt" -Width 4096 -Encoding utf8
& { klist -li 0x3e7 } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_CR-1.14_Kerberos-Tickets-Machine.txt" -Width 4096 -Encoding utf8
& { klist } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_CR-1.14_Kerberos-Tickets-Collector.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 2.1 Authorization enforcement ----

```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-2.1_User-Rights-Export.inf"; secedit /export /cfg $f /areas USER_RIGHTS
& { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' | Format-List EnableLUA, ConsentPromptBehaviorAdmin, ConsentPromptBehaviorUser, FilterAdministratorToken, EnableInstallerDetection, PromptOnSecureDesktop, LocalAccountTokenFilterPolicy } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.1_UAC-Settings.txt" -Width 4096 -Encoding utf8
& { Get-AppLockerPolicy -Effective -Xml } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.1_AppLocker-Effective-Policy.xml" -Width 4096 -Encoding utf8
& { Get-Service AppIDSvc | Format-List Name, Status, StartType } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.1_AppLocker-AppID-Service.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 2.2 Wireless use control ----

```powershell
& { netsh wlan show settings } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.2_WLAN-Settings.txt" -Width 4096 -Encoding utf8
& { netsh wlan show drivers } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.2_WLAN-Drivers.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Wireless\GPTWirelessPolicy" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.2_Wireless-Network-Policy.txt" -Width 4096 -Encoding utf8
& { Get-Service icssvc | Format-List Name, Status, StartType } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.2_Mobile-Hotspot-Service.txt" -Width 4096 -Encoding utf8
```

# ---- SR 2.3 Use control for portable & mobile devices ----

```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-2.3_Removable-Storage-Policy.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR" /v Start } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-2.3_USB-Storage-Driver-Start.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-2.3_Device-Install-Restrictions.txt" -Width 4096 -Encoding utf8
& { Get-MpComputerStatus | Format-List DeviceControl* } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-2.3_Defender-Device-Control.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-2.3_USB-Storage-History.txt" -Width 4096 -Encoding utf8
& { Get-PnpDevice -Class DiskDrive, WPD, USB | Select-Object Status, Class, FriendlyName, InstanceId } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-2.3_Portable-Devices.csv" -NoTypeInformation -Encoding UTF8
& { Get-WmiObject Win32_USBHub | Select-Object DeviceID, Name, Status } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-2.3_USB-Hubs-WMI.csv" -NoTypeInformation -Encoding UTF8
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoDriveTypeAutoRun } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-2.3_AutoRun-Policy.txt" -Width 4096 -Encoding utf8
```

# ---- SR/HDR 2.4 Mobile code ----

```powershell
& { CiTool.exe --list-policies } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_WDAC-Policies-CiTool.txt" -Width 4096 -Encoding utf8
& { Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Format-List CodeIntegrityPolicyEnforcementStatus, UsermodeCodeIntegrityPolicyEnforcementStatus, SecurityServicesRunning, VirtualizationBasedSecurityStatus } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_Code-Integrity-Enforcement.txt" -Width 4096 -Encoding utf8
& { Get-AppLockerPolicy -Effective -Xml } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_AppLocker-Effective-Policy.xml" -Width 4096 -Encoding utf8
& { Get-ExecutionPolicy -List } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_PowerShell-Execution-Policy.txt" -Width 4096 -Encoding utf8
& { $ExecutionContext.SessionState.LanguageMode } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_PowerShell-Language-Mode.txt" -Width 4096 -Encoding utf8
& { Get-WindowsOptionalFeature -Online | Where-Object FeatureName -like '*PowerShellV2*' | Format-Table FeatureName, State -AutoSize } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_PowerShell-v2-Engine.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" /v EnableSmartScreen } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_SmartScreen-Policy.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings" /v Enabled } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-2.4_Windows-Script-Host.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 2.5 Session lock ----

```powershell
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v InactivityTimeoutSecs } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.5_Machine-Inactivity-Limit.txt" -Width 4096 -Encoding utf8
& { reg query "HKCU\Software\Policies\Microsoft\Windows\Control Panel\Desktop" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.5_ScreenSaver-Lock-Policy-User.txt" -Width 4096 -Encoding utf8
& { powercfg /query SCHEME_CURRENT SUB_VIDEO } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.5_Display-Timeout-Power-Scheme.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 2.6 Remote session termination ----

```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.6_RDS-Session-Time-Limits.txt" -Width 4096 -Encoding utf8
& { query session } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.6_Active-Sessions.txt" -Width 4096 -Encoding utf8
& { qwinsta } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.6_Sessions-qwinsta.txt" -Width 4096 -Encoding utf8
& { winrm get winrm/config/winrs } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.6_WinRM-Shell-Limits.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 2.7 Concurrent session control ----

```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fSingleSessionPerUser } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.7_RDP-Single-Session.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v MaxInstanceCount } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.7_RDS-Connection-Limit-Policy.txt" -Width 4096 -Encoding utf8
& { winrm get winrm/config/service } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.7_WinRM-Service-Limits.txt" -Width 4096 -Encoding utf8
& { query user } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.7_Logged-On-Users.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 2.8 Auditable events ----

```powershell
& { auditpol /get /category:* } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.8_Audit-Policy.txt" -Width 4096 -Encoding utf8
& { auditpol /get /category:* /r } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.8_Audit-Policy-Report.csv" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v SCENoApplyLegacyAuditPolicy } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.8_Audit-Subcategory-Override.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.8_Process-CmdLine-Auditing.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.8_PowerShell-Logging-Policy.txt" -Width 4096 -Encoding utf8
& { Get-WinEvent -LogName Security -MaxEvents 5000 | Group-Object Id | Sort-Object Count -Descending | Select-Object @{n='EventId';e={$_.Name}}, Count } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-2.8_Security-Event-ID-Counts.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 2.9 Audit storage capacity ----

```powershell
& { wevtutil gl Security } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.9_Security-Log-Config.txt" -Width 4096 -Encoding utf8
& { Get-WinEvent -ListLog Security, System, Application, 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue | Select-Object LogName, IsEnabled, LogMode, MaximumSizeInBytes, FileSize, RecordCount, IsLogFull, LogFilePath } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-2.9_Event-Log-Sizes.csv" -NoTypeInformation -Encoding UTF8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.9_EventLog-Policy.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\Eventlog\Security" /v WarningLevel } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.9_Security-Log-Warning-Level.txt" -Width 4096 -Encoding utf8
& { Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID, VolumeName, FileSystem, Size, FreeSpace } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-2.9_Fixed-Disk-Space.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 2.10 Response to audit processing failures ----

```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v CrashOnAuditFail } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.10_CrashOnAuditFail.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Security" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.10_Security-Log-Retention.txt" -Width 4096 -Encoding utf8
& { Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1100,1101,1104,1105,1108} -MaxEvents 200 | Select-Object TimeCreated, Id, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-2.10_Audit-Failure-Events.csv" -NoTypeInformation -Encoding UTF8
& { Get-Service EventLog | Format-List Name, Status, StartType } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.10_EventLog-Service.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 2.11 Timestamps ----

```powershell
& { w32tm /query /status } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.11_W32Time-Status.txt" -Width 4096 -Encoding utf8
& { w32tm /query /configuration } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.11_W32Time-Configuration.txt" -Width 4096 -Encoding utf8
& { w32tm /query /source } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.11_W32Time-Source.txt" -Width 4096 -Encoding utf8
& { w32tm /query /peers } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.11_W32Time-Peers.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\W32Time" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.11_W32Time-Policy.txt" -Width 4096 -Encoding utf8
& { Get-TimeZone | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-2.11_Time-Zone.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 2.12 Non-repudiation ----

```powershell
& { Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4634,4648,4672,4688,4719,4720,4726,4728,4732,4738,4756} -MaxEvents 1000 | Select-Object TimeCreated, Id, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-2.12_Attribution-Events.csv" -NoTypeInformation -Encoding UTF8
& { Get-LocalUser | Where-Object { $_.Name -match 'admin|operator|engineer|user|scada|hmi|service|test|guest' } | Select-Object Name, Enabled, LastLogon, Description } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-2.12_Possible-Shared-Accounts.csv" -NoTypeInformation -Encoding UTF8
```

# ---- HDR 2.13 Use of physical diagnostic & test interfaces ----

```powershell
& { bcdedit /enum '{current}' } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-2.13_Boot-Debug-Settings.txt" -Width 4096 -Encoding utf8
& { bcdedit /enum '{bootmgr}' } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-2.13_Boot-Manager-Settings.txt" -Width 4096 -Encoding utf8
& { Get-PnpDevice -Class Ports | Select-Object Status, FriendlyName, InstanceId } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-2.13_Serial-COM-Ports.csv" -NoTypeInformation -Encoding UTF8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-2.13_Kernel-DMA-Policy.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR" /v Start } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-2.13_USB-Storage-Driver-Start.txt" -Width 4096 -Encoding utf8
& { Get-CimInstance Win32_BIOS | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-2.13_Firmware-BIOS-Info.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 3.1 Communication integrity ----

```powershell
& { Get-SmbServerConfiguration | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.1_SMB-Server-Configuration.txt" -Width 4096 -Encoding utf8
& { Get-SmbClientConfiguration | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.1_SMB-Client-Configuration.txt" -Width 4096 -Encoding utf8
& { Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol | Format-List FeatureName, State } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.1_SMBv1-Feature.txt" -Width 4096 -Encoding utf8
& { Get-SmbConnection | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.1_SMB-Connections.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\LDAP" /v LDAPClientIntegrity } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.1_LDAP-Client-Signing.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" /v LDAPServerIntegrity } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.1_LDAP-Server-Signing.txt" -Width 4096 -Encoding utf8
```

# ---- SR/HDR 3.2 Protection from malicious code ----

```powershell
& { Get-MpComputerStatus | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-3.2_Defender-Status.txt" -Width 4096 -Encoding utf8
& { Get-MpPreference | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-3.2_Defender-Preferences-ASR.txt" -Width 4096 -Encoding utf8
& { Get-MpThreatDetection | Select-Object InitialDetectionTime, ThreatID, ActionSuccess, ProcessName, DomainUser, @{n='Resources';e={$_.Resources -join ';'}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-HDR-3.2_Defender-Threat-History.csv" -NoTypeInformation -Encoding UTF8
& { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | Format-List displayName, productState, pathToSignedProductExe } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-HDR-3.2_Registered-AV-Products.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 3.3 Security functionality verification ----

```powershell
& { Get-Service WinDefend, mpssvc, BFE, EventLog, AppIDSvc, wscsvc, Sense, Sysmon, Sysmon64 -ErrorAction SilentlyContinue | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.3_Security-Services-State.csv" -NoTypeInformation -Encoding UTF8
& { gpresult /r /scope computer } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.3_GPO-Last-Applied.txt" -Width 4096 -Encoding utf8
& { Get-MpComputerStatus | Format-List AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, NISEnabled, IsTamperProtected, AntivirusSignatureLastUpdated, QuickScanEndTime, FullScanEndTime } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.3_Defender-Protection-Health.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 3.4 Software & information integrity ----

```powershell
& { Confirm-SecureBootUEFI } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.4_Secure-Boot-State.txt" -Width 4096 -Encoding utf8
& { Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.4_Device-Guard-HVCI.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.4_DeviceGuard-Registry.txt" -Width 4096 -Encoding utf8
& { Get-Tpm | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.4_TPM-Status.txt" -Width 4096 -Encoding utf8
& { Get-CimInstance Win32_PnPSignedDriver | Select-Object DeviceName, DriverProviderName, DriverVersion, DriverDate, IsSigned, Signer, InfName } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.4_Driver-Signing.csv" -NoTypeInformation -Encoding UTF8
& { DISM /Online /Cleanup-Image /CheckHealth } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.4_Component-Store-Health.txt" -Width 4096 -Encoding utf8
& { Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 500 | Select-Object TimeCreated, Id, LevelDisplayName, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.4_CodeIntegrity-Events.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 3.5 Input validation ----

```powershell
& { Get-ProcessMitigation -System } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.5_Exploit-Protection-System.txt" -Width 4096 -Encoding utf8
& { Get-CimInstance Win32_OperatingSystem | Format-List DataExecutionPrevention_Available, DataExecutionPrevention_32BitApplications, DataExecutionPrevention_Drivers, DataExecutionPrevention_SupportPolicy } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.5_DEP-Policy.txt" -Width 4096 -Encoding utf8
& { Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.5_Exposed-Listening-TCP.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 3.6 Deterministic output ----

```powershell
& { Get-CimInstance Win32_OSRecoveryConfiguration | Format-List AutoReboot, DebugInfoType, WriteToSystemLog, SendAdminAlert, DebugFilePath } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.6_OS-Crash-Recovery-Behaviour.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 3.7 Error handling ----

```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.7_WER-Policy.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.7_WER-Settings.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.7_Crash-Dump-Settings.txt" -Width 4096 -Encoding utf8
& { Get-ChildItem "$env:SystemRoot\Minidump", "$env:SystemRoot\MEMORY.DMP", "$env:ProgramData\Microsoft\Windows\WER\ReportArchive" -ErrorAction SilentlyContinue | Select-Object FullName, Length, LastWriteTime } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.7_Crash-Dump-Files.csv" -NoTypeInformation -Encoding UTF8
& { Get-WinEvent -FilterHashtable @{LogName='Application'; Level=1,2} -MaxEvents 500 | Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.7_Application-Errors.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 3.8 Session integrity ----

```powershell
& { Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'" | Format-List TerminalName, SecurityLayer, MinEncryptionLevel, UserAuthenticationRequired } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.8_RDP-Session-Security.txt" -Width 4096 -Encoding utf8
& { Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' | Format-List SecurityLayer, MinEncryptionLevel, fEncryptRPCTraffic, UserAuthentication } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.8_RDS-Encryption-Policy.txt" -Width 4096 -Encoding utf8
& { winrm get winrm/config/service } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.8_WinRM-Service-Auth-Encryption.txt" -Width 4096 -Encoding utf8
& { winrm get winrm/config/client } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.8_WinRM-Client-Auth-Encryption.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 3.9 Protection of audit information ----

```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-3.9_Audit-Log-User-Rights.inf"; secedit /export /cfg $f /areas USER_RIGHTS
& { icacls "$env:SystemRoot\System32\winevt\Logs" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.9_Event-Log-Folder-ACL.txt" -Width 4096 -Encoding utf8
& { wevtutil gl Security } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-3.9_Security-Channel-Access.txt" -Width 4096 -Encoding utf8
& { Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102} -MaxEvents 100 | Select-Object TimeCreated, Id, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.9_Security-Log-Cleared-1102.csv" -NoTypeInformation -Encoding UTF8
& { Get-WinEvent -FilterHashtable @{LogName='System'; Id=104} -MaxEvents 100 | Select-Object TimeCreated, Id, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-3.9_System-Log-Cleared-104.csv" -NoTypeInformation -Encoding UTF8
```

# ---- HDR 3.10 Support for updates ----

```powershell
& { Get-HotFix | Select-Object HotFixID, Description, InstalledOn, InstalledBy } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.10_Installed-Updates.csv" -NoTypeInformation -Encoding UTF8
& { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Format-List ProductName, DisplayVersion, EditionID, InstallationType, CurrentBuild, UBR, ReleaseId } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.10_OS-Build-UBR.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.10_Windows-Update-Policy.txt" -Width 4096 -Encoding utf8
& { Get-Service wuauserv, UsoSvc, BITS, TrustedInstaller | Select-Object Name, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.10_Update-Services.csv" -NoTypeInformation -Encoding UTF8
& { Get-WinEvent -LogName 'Microsoft-Windows-WindowsUpdateClient/Operational' -MaxEvents 300 | Select-Object TimeCreated, Id, LevelDisplayName, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.10_WindowsUpdate-Client-Events.csv" -NoTypeInformation -Encoding UTF8
& { DISM /Online /Get-Packages /Format:Table } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.10_Servicing-Packages.txt" -Width 4096 -Encoding utf8
```

# ---- HDR 3.11 Physical tamper resistance & detection ----

```powershell
& { manage-bde -status } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.11_BitLocker-Status.txt" -Width 4096 -Encoding utf8
& { Get-BitLockerVolume | Select-Object MountPoint, VolumeType, VolumeStatus, ProtectionStatus, EncryptionMethod, EncryptionPercentage, LockStatus, @{n='KeyProtectorTypes';e={($_.KeyProtector.KeyProtectorType) -join ';'}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.11_BitLocker-Volumes.csv" -NoTypeInformation -Encoding UTF8
& { tpmtool getdeviceinformation } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.11_TPM-Device-Information.txt" -Width 4096 -Encoding utf8
$f = Join-Path $PWD "${env:COMPUTERNAME}_HDR-3.11_System-Information-Report.txt"; Start-Process -FilePath msinfo32.exe -ArgumentList "/report `"$f`"" -Wait
& { Get-CimInstance Win32_SystemEnclosure | Format-List Manufacturer, ChassisTypes, SerialNumber, SMBIOSAssetTag, SecurityStatus, LockPresent } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.11_Chassis-Enclosure.txt" -Width 4096 -Encoding utf8
```

# ---- HDR 3.12 Provisioning product supplier roots of trust ----

```powershell
& { Confirm-SecureBootUEFI } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.12_Secure-Boot-Enabled.txt" -Width 4096 -Encoding utf8
& { [System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI -Name db).Bytes) -match 'Windows UEFI CA 2023' } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.12_SecureBoot-db-Windows-UEFI-CA-2023.txt" -Width 4096 -Encoding utf8
& { [System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI -Name KEK).Bytes) -match 'Microsoft Corporation KEK 2K CA 2023' } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.12_SecureBoot-KEK-2023-CA.txt" -Width 4096 -Encoding utf8
& { [System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI -Name PK).Bytes) -match 'DO NOT TRUST|DO NOT SHIP' } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.12_SecureBoot-PK-PKfail-Test.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.12_SecureBoot-Servicing-Registry.txt" -Width 4096 -Encoding utf8
$f = Join-Path $PWD "${env:COMPUTERNAME}_HDR-3.12_SecureBoot-db-Export.bin"; Get-SecureBootUEFI -Name db -OutputFilePath $f
$f = Join-Path $PWD "${env:COMPUTERNAME}_HDR-3.12_SecureBoot-dbx-Export.bin"; Get-SecureBootUEFI -Name dbx -OutputFilePath $f
```

# ---- HDR 3.13 Provisioning asset owner roots of trust ----

```powershell
& { Get-ChildItem Cert:\LocalMachine\Root | Select-Object Subject, Issuer, Thumbprint, NotBefore, NotAfter } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.13_Trusted-Root-CAs.csv" -NoTypeInformation -Encoding UTF8
& { Get-ChildItem Cert:\LocalMachine\CA | Select-Object Subject, Issuer, Thumbprint, NotAfter } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.13_Intermediate-CAs.csv" -NoTypeInformation -Encoding UTF8
& { certutil -enterprise -store NTAuth } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.13_Enterprise-NTAuth-Store.txt" -Width 4096 -Encoding utf8
& { CiTool.exe --list-policies } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.13_WDAC-Signed-Policies.txt" -Width 4096 -Encoding utf8
$f = Join-Path $PWD "${env:COMPUTERNAME}_HDR-3.13_SecureBoot-PK-Export.bin"; Get-SecureBootUEFI -Name PK -OutputFilePath $f
$f = Join-Path $PWD "${env:COMPUTERNAME}_HDR-3.13_SecureBoot-KEK-Export.bin"; Get-SecureBootUEFI -Name KEK -OutputFilePath $f
```

# ---- HDR 3.14 Integrity of the boot process ----

```powershell
& { Confirm-SecureBootUEFI } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.14_Secure-Boot-Enabled.txt" -Width 4096 -Encoding utf8
& { bcdedit /enum '{current}' } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.14_Boot-Integrity-Flags.txt" -Width 4096 -Encoding utf8
& { Get-ChildItem "$env:SystemRoot\Logs\MeasuredBoot" | Select-Object Name, Length, LastWriteTime } | Export-Csv -Path ".\${env:COMPUTERNAME}_HDR-3.14_Measured-Boot-Logs.csv" -NoTypeInformation -Encoding UTF8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Policies\EarlyLaunch" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.14_Early-Launch-AntiMalware-Policy.txt" -Width 4096 -Encoding utf8
& { Get-ComputerInfo -Property BiosFirmwareType, BiosSMBIOSBIOSVersion, BiosReleaseDate | Format-List } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_HDR-3.14_Firmware-Type.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 4.1 Information confidentiality ----

```powershell
& { manage-bde -status } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.1_BitLocker-Encryption-Status.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\FVE" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.1_BitLocker-Policy.txt" -Width 4096 -Encoding utf8
& { Get-SmbShare | Select-Object Name, Path, Description, EncryptData, FolderEnumerationMode, CurrentUsers } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-4.1_SMB-Shares.csv" -NoTypeInformation -Encoding UTF8
& { Get-SmbShare | Get-SmbShareAccess | Select-Object Name, AccountName, AccessControlType, AccessRight } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-4.1_SMB-Share-Permissions.csv" -NoTypeInformation -Encoding UTF8
& { Get-SmbServerConfiguration | Format-List EncryptData, RejectUnencryptedAccess } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.1_SMB-Encryption-Setting.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 4.2 Information persistence ----

```powershell
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v ClearPageFileAtShutdown } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.2_Clear-PageFile-At-Shutdown.txt" -Width 4096 -Encoding utf8
& { powercfg /a } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.2_Sleep-Hibernate-States.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v CachedLogonsCount } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.2_Cached-Logons-Count.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 4.3 Use of cryptography ----

```powershell
& { Get-TlsCipherSuite | Format-Table Name, Exchange, Cipher, CipherLength, Hash -AutoSize } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.3_TLS-Cipher-Suites.txt" -Width 4096 -Encoding utf8
& { Get-TlsEccCurve } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.3_TLS-ECC-Curves.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002" } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.3_Cipher-Suite-Order-Policy.txt" -Width 4096 -Encoding utf8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy" /v Enabled } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-4.3_FIPS-Mode.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 5.1 Network segmentation ----

```powershell
& { Get-NetFirewallProfile | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-5.1_Firewall-Profiles.txt" -Width 4096 -Encoding utf8
& { Get-NetFirewallRule | Select-Object Name, DisplayName, Enabled, Profile, Direction, Action, PolicyStoreSourceType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-5.1_Firewall-Rules.csv" -NoTypeInformation -Encoding UTF8
& { netsh advfirewall show allprofiles } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-5.1_Firewall-All-Profiles-netsh.txt" -Width 4096 -Encoding utf8
& { netsh advfirewall firewall show rule name=all verbose } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-5.1_Firewall-Rules-Verbose.txt" -Width 4096 -Encoding utf8
& { ipconfig /all } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-5.1_IP-Configuration.txt" -Width 4096 -Encoding utf8
& { route print } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-5.1_Routing-Table.txt" -Width 4096 -Encoding utf8
& { arp -a } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-5.1_ARP-Neighbors.txt" -Width 4096 -Encoding utf8
```

# ---- SR 5.2 Zone boundary protection ----

```powershell
& { Get-NetIPInterface | Select-Object ifIndex, InterfaceAlias, AddressFamily, Forwarding, ConnectionState, Dhcp } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.2_IP-Forwarding-Interfaces.csv" -NoTypeInformation -Encoding UTF8
& { reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" /v IPEnableRouter } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-5.2_IP-Enable-Router.txt" -Width 4096 -Encoding utf8
& { Get-Service RemoteAccess, SharedAccess -ErrorAction SilentlyContinue | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.2_Routing-ICS-Services.csv" -NoTypeInformation -Encoding UTF8
& { Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -match 'Bridge' } | Select-Object Name, InterfaceDescription, Status } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.2_Network-Bridge-Adapters.csv" -NoTypeInformation -Encoding UTF8
& { netsh winhttp show proxy } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-5.2_WinHTTP-Proxy.txt" -Width 4096 -Encoding utf8
```

# ---- SR 5.3 General-purpose person-to-person comms restrictions ----

```powershell
& { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.DisplayName -match 'Outlook|Thunderbird|Teams|Skype|Slack|Zoom|WhatsApp|Telegram' -or $_.DisplayName -match 'Discord|Signal|Webex|Chrome|Firefox|Edge|Opera|Brave' } | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.3_P2P-Messaging-Software.csv" -NoTypeInformation -Encoding UTF8
& { Get-AppxPackage -AllUsers | Where-Object { $_.Name -match 'Teams|Skype|WhatsApp|Outlook|communicationsapps|Zoom|Telegram|Discord|Signal' } | Select-Object Name, Version, Publisher } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.3_P2P-Messaging-Store-Apps.csv" -NoTypeInformation -Encoding UTF8
& { Get-Process | Where-Object { $_.ProcessName -match 'outlook|thunderbird|teams|skype|slack|zoom|whatsapp|telegram' -or $_.ProcessName -match 'discord|signal|chrome|firefox|msedge|opera|brave' } | Select-Object ProcessName, Id, Path } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.3_P2P-Messaging-Processes.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR 5.4 Application partitioning ----

```powershell
& { Get-CimInstance Win32_ComputerSystem | Format-List Manufacturer, Model, HypervisorPresent } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-5.4_Virtualization-Partitioning.txt" -Width 4096 -Encoding utf8
& { Get-Process -IncludeUserName | Select-Object ProcessName, Id, UserName, Path } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.4_Process-Owners.csv" -NoTypeInformation -Encoding UTF8
& { Get-WindowsFeature | Where-Object Installed | Select-Object Name, DisplayName, FeatureType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-5.4_Installed-Server-Roles.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 6.1 Audit log accessibility ----

```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-6.1_Security-Log.evtx"; wevtutil epl Security $f /ow:true
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-6.1_System-Log.evtx"; wevtutil epl System $f /ow:true
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-6.1_Application-Log.evtx"; wevtutil epl Application $f /ow:true
& { Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Where-Object { $_.RecordCount -gt 0 } | Select-Object LogName, IsEnabled, LogMode, RecordCount, FileSize, MaximumSizeInBytes, LastWriteTime } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-6.1_Log-Inventory.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 6.2 Continuous monitoring ----

```powershell
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding" /s } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-6.2_Event-Forwarding-Policy.txt" -Width 4096 -Encoding utf8
& { Get-Service | Where-Object { $_.Name -match 'Sysmon|Sense|WinDefend|Wecsvc|WinRM' -or $_.DisplayName -match 'forward|agent|monitor|log collector' } | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-6.2_Monitoring-Agent-Services.csv" -NoTypeInformation -Encoding UTF8
& { reg query "HKLM\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status" /v OnboardingState } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-6.2_Defender-Endpoint-Onboarding.txt" -Width 4096 -Encoding utf8
& { Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 200 | Select-Object TimeCreated, Id, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-6.2_Sysmon-Recent-Events.csv" -NoTypeInformation -Encoding UTF8
& { wecutil es } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-6.2_WEF-Collector-Subscriptions.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 7.1 Denial of service protection ----

```powershell
& { Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.1_Listening-TCP-Ports.csv" -NoTypeInformation -Encoding UTF8
& { Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.1_Listening-UDP-Ports.csv" -NoTypeInformation -Encoding UTF8
& { netsh int tcp show global } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.1_TCP-Global-Settings.txt" -Width 4096 -Encoding utf8
& { Get-NetFirewallProfile | Format-List Name, Enabled, DefaultInboundAction, DefaultOutboundAction } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.1_Firewall-Profiles.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 7.2 Resource management ----

```powershell
& { Get-CimInstance Win32_OperatingSystem | Format-List TotalVisibleMemorySize, FreePhysicalMemory, TotalVirtualMemorySize, FreeVirtualMemory, LastBootUpTime } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.2_Memory-Capacity.txt" -Width 4096 -Encoding utf8
& { Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" | Format-List PercentProcessorTime, PercentPrivilegedTime, PercentInterruptTime } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.2_CPU-Load.txt" -Width 4096 -Encoding utf8
& { Get-Process | Sort-Object CPU -Descending | Select-Object -First 25 ProcessName, Id, CPU, WorkingSet64, Handles } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.2_Top-Processes.csv" -NoTypeInformation -Encoding UTF8
& { Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID, Size, FreeSpace } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.2_Disk-Space.csv" -NoTypeInformation -Encoding UTF8
& { Get-CimInstance Win32_PageFileUsage | Format-List Name, AllocatedBaseSize, CurrentUsage, PeakUsage } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.2_PageFile-Usage.txt" -Width 4096 -Encoding utf8
& { fsutil quota query C: } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.2_Disk-Quotas-C.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 7.3 Control system backup ----

```powershell
& { wbadmin get versions } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.3_Windows-Backup-Versions.txt" -Width 4096 -Encoding utf8
& { vssadmin list shadows } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.3_Shadow-Copies.txt" -Width 4096 -Encoding utf8
& { vssadmin list writers } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.3_VSS-Writers.txt" -Width 4096 -Encoding utf8
& { Get-ComputerRestorePoint | Select-Object CreationTime, Description, SequenceNumber, RestorePointType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.3_System-Restore-Points.csv" -NoTypeInformation -Encoding UTF8
& { Get-WBPolicy | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.3_Windows-Server-Backup-Policy.txt" -Width 4096 -Encoding utf8
& { Get-Service | Where-Object { $_.DisplayName -match 'Backup|Veeam|Acronis|Macrium|Commvault|Veritas|Arcserve' } | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.3_Backup-Software-Services.csv" -NoTypeInformation -Encoding UTF8
& { Get-WinEvent -LogName 'Microsoft-Windows-Backup' -MaxEvents 100 | Select-Object TimeCreated, Id, LevelDisplayName, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.3_Backup-Events.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 7.4 Control system recovery & reconstitution ----

```powershell
& { reagentc /info } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.4_Recovery-Environment.txt" -Width 4096 -Encoding utf8
& { vssadmin list shadowstorage } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.4_Shadow-Storage.txt" -Width 4096 -Encoding utf8
& { bcdedit /enum all } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.4_Boot-Recovery-Entries.txt" -Width 4096 -Encoding utf8
& { Get-WinEvent -FilterHashtable @{LogName='System'; Id=41,1074,6005,6006,6008} -MaxEvents 100 | Select-Object TimeCreated, Id, ProviderName, Message } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.4_Restart-Recovery-Events.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR 7.5 Emergency power ----

```powershell
& { powercfg /a } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-7.5_Power-Sleep-States.txt" -Width 4096 -Encoding utf8
& { powercfg /getactivescheme } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-7.5_Active-Power-Scheme.txt" -Width 4096 -Encoding utf8
& { Get-CimInstance Win32_Battery | Format-List Name, DeviceID, BatteryStatus, EstimatedChargeRemaining, EstimatedRunTime } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-7.5_Battery-UPS-Devices.txt" -Width 4096 -Encoding utf8
& { Get-Service | Where-Object { $_.DisplayName -match 'UPS|PowerChute|PowerPanel|Intelligent Power' } | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-7.5_UPS-Software-Services.csv" -NoTypeInformation -Encoding UTF8
```

# ---- SR/CR 7.6 Network & security configuration settings ----

```powershell
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-7.6_GPResult-Computer.html"; gpresult /scope computer /h $f /f
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-7.6_GPResult-Report.html"; gpresult /h $f /f
$f = Join-Path $PWD "${env:COMPUTERNAME}_SR-CR-7.6_Full-Security-Template.inf"; secedit /export /cfg $f
& { auditpol /get /category:* /r } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.6_Audit-Policy-Report.csv" -Width 4096 -Encoding utf8
& { netsh advfirewall show allprofiles } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.6_Firewall-Policy-Summary.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 7.7 Least functionality ----

```powershell
& { Get-WindowsOptionalFeature -Online | Where-Object State -eq 'Enabled' | Select-Object FeatureName, State } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_Enabled-Optional-Features.csv" -NoTypeInformation -Encoding UTF8
& { Get-WindowsFeature | Where-Object Installed | Select-Object Name, DisplayName, FeatureType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_Installed-Server-Features.csv" -NoTypeInformation -Encoding UTF8
& { Get-Service | Select-Object Name, DisplayName, Status, StartType } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_Services-All.csv" -NoTypeInformation -Encoding UTF8
& { netstat -ano } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.7_Netstat-Connections.txt" -Width 4096 -Encoding utf8
& { Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_Listening-TCP-Ports.csv" -NoTypeInformation -Encoding UTF8
& { Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_Startup-Commands.csv" -NoTypeInformation -Encoding UTF8
& { Get-NetAdapterBinding | Where-Object Enabled | Select-Object Name, DisplayName, ComponentID } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_Adapter-Protocol-Bindings.csv" -NoTypeInformation -Encoding UTF8
& { Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | Select-Object Description, TcpipNetbiosOptions, @{n='IPAddress';e={$_.IPAddress -join ';'}} } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.7_NetBIOS-Over-TCPIP.csv" -NoTypeInformation -Encoding UTF8
& { reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" /v EnableMulticast } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.7_LLMNR-Policy.txt" -Width 4096 -Encoding utf8
```

# ---- SR/CR 7.8 Component inventory ----

```powershell
& { systeminfo } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.8_SystemInfo.txt" -Width 4096 -Encoding utf8
& { Get-ComputerInfo } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.8_Computer-Info.txt" -Width 4096 -Encoding utf8
& { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.8_Installed-Software.csv" -NoTypeInformation -Encoding UTF8
& { Get-AppxPackage -AllUsers | Select-Object Name, Version, Publisher, Architecture } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.8_Installed-Store-Apps.csv" -NoTypeInformation -Encoding UTF8
& { Get-Package -ProviderName Programs, msi | Select-Object Name, Version, ProviderName, Source } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.8_Installed-Packages.csv" -NoTypeInformation -Encoding UTF8
& { Get-HotFix | Select-Object HotFixID, Description, InstalledOn, InstalledBy } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.8_Hotfix-Inventory.csv" -NoTypeInformation -Encoding UTF8
& { Get-PnpDevice -PresentOnly | Select-Object Class, FriendlyName, Manufacturer, Status, InstanceId } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-7.8_Hardware-Devices.csv" -NoTypeInformation -Encoding UTF8
& { Get-CimInstance Win32_Processor | Format-List Name, Manufacturer, NumberOfCores, NumberOfLogicalProcessors } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-7.8_Processor-Info.txt" -Width 4096 -Encoding utf8
Get-ChildItem ".\${env:COMPUTERNAME}_*" -File | Where-Object { $_.Name -notlike '*_00_Transcript.txt' -and $_.Name -notlike '*_00_Manifest_SHA256.csv' } | Get-FileHash -Algorithm SHA256 | Select-Object @{n='File';e={Split-Path $_.Path -Leaf}}, Hash | Export-Csv -Path ".\${env:COMPUTERNAME}_00_Manifest_SHA256.csv" -NoTypeInformation -Encoding UTF8
Stop-Transcript
Get-FileHash ".\${env:COMPUTERNAME}_00_Transcript.txt", ".\${env:COMPUTERNAME}_00_Manifest_SHA256.csv" -Algorithm SHA256
```

## Active Directory commands (domain controller, or where the domain is in scope)

These read the whole domain (users, groups, computers, password policies). They need the ActiveDirectory PowerShell module (present on domain controllers, or RSAT). Paste them after the batch above, before the close-out lines, or run them one at a time.

```powershell
& { Get-ADComputer -Filter * -Properties OperatingSystem, OperatingSystemServicePack, IPv4Address, LastLogonDate | Select-Object Name, DNSHostName, OperatingSystem, OperatingSystemServicePack, IPv4Address, LastLogonDate } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.2_AD-Computers.csv" -NoTypeInformation -Encoding UTF8
& { Get-ADServiceAccount -Filter * | Select-Object Name, ObjectClass, Enabled, DistinguishedName } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.2_AD-Managed-Service-Accounts.csv" -NoTypeInformation -Encoding UTF8
& { Get-ADUser -Filter * -Properties DisplayName, Department, Title, EmailAddress, LastLogonDate, Enabled | Select-Object Name, SamAccountName, DisplayName, Department, Title, EmailAddress, LastLogonDate, Enabled } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.3_AD-Users.csv" -NoTypeInformation -Encoding UTF8
& { Get-ADGroup -Filter * | ForEach-Object { $group = $_.Name; Get-ADGroupMember -Identity $_ | Select-Object @{Name='GroupName';Expression={$group}}, Name, SamAccountName, ObjectClass } } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.3_AD-Groups-And-Members.csv" -NoTypeInformation -Encoding UTF8
& { Get-ADUser -Filter * -Properties UserPrincipalName | Where-Object UserPrincipalName | Group-Object UserPrincipalName | Where-Object Count -gt 1 | Select-Object Name, Count } | Export-Csv -Path ".\${env:COMPUTERNAME}_SR-CR-1.4_AD-Duplicate-UPN.csv" -NoTypeInformation -Encoding UTF8
& { Get-ADDefaultDomainPasswordPolicy | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.7_AD-Default-Password-Policy.txt" -Width 4096 -Encoding utf8
& { Get-ADFineGrainedPasswordPolicy -Filter * | Format-List * } *>&1 | Out-File -FilePath ".\${env:COMPUTERNAME}_SR-CR-1.7_AD-Fine-Grained-Password-Policies.txt" -Width 4096 -Encoding utf8
```
