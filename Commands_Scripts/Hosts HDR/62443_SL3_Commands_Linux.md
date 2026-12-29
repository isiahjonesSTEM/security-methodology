# ISA/IEC 62443-3-3 / 4-2 SL-3 checklist commands - Linux host (HDR)

Read-only commands for each 3-3 SR and 4-2 CR / HDR requirement on a general-purpose Linux host device (HDR). Covers the Debian/Ubuntu and RHEL/Fedora families; where a tool differs by distribution, both are given and the one that is absent simply returns "command not found", which is itself evidence. Each line is complete on its own: copy it, paste it into a root shell and press Enter. It writes one file into the current directory, named for the host, the requirement and what the file holds.

## How to run

1. Open a terminal and become root (many reads need it; without root some return "Permission denied"):

```bash
sudo -i
```

2. Set a short host variable and go to the folder that should hold the output (every file is written to the current directory):

```bash
H=$(hostname -s); cd /path/to/evidence 2>/dev/null || cd .
```

3. Start the session record and the collection-info file (who, when, where):

```bash
script -q -a "./${H}_00_Transcript.txt"
{ echo "Collected: $(date -Is)"; echo "Host: $(hostname -f)"; echo "Collector: $(id -un)"; echo "Folder: $PWD"; id; } > "./${H}_00_Collection-Info.txt" 2>&1
```

4. Run commands one at a time from the requirement sections below. Re-set `H=$(hostname -s)` if you open a new shell.

5. Close out: hash every file and stop the session record.

```bash
find . -maxdepth 1 -type f -name "${H}_*" ! -name '*_00_Transcript.txt' ! -name '*_00_Manifest_SHA256.txt' -print0 | xargs -0 sha256sum > "./${H}_00_Manifest_SHA256.txt" 2>&1
sha256sum "./${H}_00_Transcript.txt" "./${H}_00_Manifest_SHA256.txt"
exit
```

## Output files

File name: `<HOST>_<requirement>_<content>.txt`, for example `web01_SR-CR-1.1_Local-Accounts.txt` or `web01_HDR-3.14_Secure-Boot-State.txt`. The requirement part is the checklist label with "/" and spaces written as "-" (SR/CR 1.1 = SR-CR-1.1, SR/HDR 2.4 = SR-HDR-2.4, HDR 2.13 = HDR-2.13, CR 1.14 = CR-1.14). Output is plain text; an error message or an empty file is evidence too (for example "command not found" shows a feature is absent, and no output for empty-password accounts shows there are none).

## Read-only and evidence handling

Every command only reads configuration, state and logs. None changes the host.

Never collected: password hashes (do not `cat /etc/shadow` or `/etc/gshadow`; the account commands below show status only and list just the usernames of any empty-password accounts), private keys (`/etc/ssh/*_key`, PKI private keys), Wi-Fi PSKs and 802.1X secrets (NetworkManager `system-connections` files and `wpa_supplicant.conf` are listed by name only, never read), LUKS key material (only `luksDump` metadata), and IPsec/Kerberos secrets (presence only). Do not run any package install/upgrade/remove, `systemctl start/stop/restart/enable/disable`, firewall or `sysctl -w` changes, `auditctl -w/-D`, `useradd/usermod`, `faillock --reset`, or any other write during V&V. Use only read verbs (`show`, `status`, `list`, `-S`, `--show`, `is-active`, `is-enabled`).

Audit, journal and login exports contain user and host names. Store the whole folder only on the encrypted evidence share, follow the project retention / classification policy and never email it in cleartext.

Run as root. Some tools are distribution- or role-specific (`nft` vs `iptables`, `firewalld` vs `ufw`, `apt`/`dpkg` vs `dnf`/`rpm`, SELinux vs AppArmor, `auditd`, `chrony` vs `ntp`) and return "command not found" when absent; that absence is evidence. Steps that are hardware or firmware only (UEFI/BIOS setup, physical seals) are captured by photo per the checklist; the commands here collect the OS-visible settings.

## FR 1 - Identification & Authentication Control (IAC)

### SR/CR 1.1 - Human user identification & authentication

**Output:** `<HOST>_SR-CR-1.1_Local-Accounts.txt`
```bash
{ getent passwd ; } > "./${H}_SR-CR-1.1_Local-Accounts.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.1_Password-Status.txt`
```bash
{ passwd -Sa 2>/dev/null ; } > "./${H}_SR-CR-1.1_Password-Status.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.1_Empty-Password-Accounts.txt`
```bash
{ awk -F: '($2==""){print $1" has an empty password"}' /etc/shadow 2>/dev/null ; } > "./${H}_SR-CR-1.1_Empty-Password-Accounts.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.1_SSH-Auth-Settings.txt`
```bash
{ sshd -T 2>/dev/null | grep -Ei 'permitrootlogin|passwordauthentication|pubkeyauthentication|permitemptypasswords|usepam|kbdinteractiveauthentication' ; } > "./${H}_SR-CR-1.1_SSH-Auth-Settings.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.1_Autologin.txt`
```bash
{ grep -riE 'autologin|automaticlogin' /etc/gdm3 /etc/gdm /etc/lightdm /etc/sddm.conf /etc/sddm.conf.d 2>/dev/null ; } > "./${H}_SR-CR-1.1_Autologin.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.1_Logged-On-Users.txt`
```bash
{ who -a; echo '==='; w ; } > "./${H}_SR-CR-1.1_Logged-On-Users.txt" 2>&1
```

### SR/CR 1.2 - Software process & device identification & authentication

**Output:** `<HOST>_SR-CR-1.2_Service-Accounts.txt`
```bash
{ systemctl show '*.service' --property=Id,User,Group,DynamicUser --no-pager 2>/dev/null | paste -sd' \n' - ; } > "./${H}_SR-CR-1.2_Service-Accounts.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.2_Machine-Identity.txt`
```bash
{ hostnamectl 2>/dev/null; echo '==='; cat /etc/machine-id 2>/dev/null ; } > "./${H}_SR-CR-1.2_Machine-Identity.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.2_Wired-8021X.txt`
```bash
{ nmcli -f NAME,TYPE,DEVICE connection show 2>/dev/null; echo '==='; grep -rilE 'eap|identity|8021x' /etc/wpa_supplicant 2>/dev/null ; } > "./${H}_SR-CR-1.2_Wired-8021X.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.2_IPsec-Policy.txt`
```bash
{ ip xfrm policy 2>/dev/null; echo '==='; swanctl --list-conns 2>/dev/null; ipsec statusall 2>/dev/null | head -40 ; } > "./${H}_SR-CR-1.2_IPsec-Policy.txt" 2>&1
```

### SR/CR 1.3 - Account management

**Output:** `<HOST>_SR-CR-1.3_Groups-and-Members.txt`
```bash
{ getent group ; } > "./${H}_SR-CR-1.3_Groups-and-Members.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.3_Privileged-Group-Members.txt`
```bash
{ getent group sudo wheel adm admin root 2>/dev/null ; } > "./${H}_SR-CR-1.3_Privileged-Group-Members.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.3_Sudoers.txt`
```bash
{ cat /etc/sudoers 2>/dev/null; echo '==='; cat /etc/sudoers.d/* 2>/dev/null ; } > "./${H}_SR-CR-1.3_Sudoers.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.3_Account-Summary.txt`
```bash
{ lslogins 2>/dev/null ; } > "./${H}_SR-CR-1.3_Account-Summary.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.3_Useradd-Defaults.txt`
```bash
{ cat /etc/default/useradd 2>/dev/null; echo '==='; grep -vE '^\s*#|^\s*$' /etc/login.defs 2>/dev/null ; } > "./${H}_SR-CR-1.3_Useradd-Defaults.txt" 2>&1
```

### SR/CR 1.4 - Identifier management

**Output:** `<HOST>_SR-CR-1.4_UIDs.txt`
```bash
{ getent passwd | awk -F: '{print $3"  "$1}' | sort -n ; } > "./${H}_SR-CR-1.4_UIDs.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.4_Duplicate-UIDs.txt`
```bash
{ getent passwd | awk -F: '{print $3}' | sort | uniq -d ; } > "./${H}_SR-CR-1.4_Duplicate-UIDs.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.4_Duplicate-Usernames.txt`
```bash
{ getent passwd | cut -d: -f1 | sort | uniq -d ; } > "./${H}_SR-CR-1.4_Duplicate-Usernames.txt" 2>&1
```

### SR/CR 1.5 - Authenticator management

**Output:** `<HOST>_SR-CR-1.5_Login-Defs-Aging.txt`
```bash
{ grep -E '^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE|PASS_MIN_LEN|ENCRYPT_METHOD)' /etc/login.defs 2>/dev/null ; } > "./${H}_SR-CR-1.5_Login-Defs-Aging.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.5_PAM-Password-Stack.txt`
```bash
{ cat /etc/pam.d/common-password 2>/dev/null; echo '=== system-auth ==='; cat /etc/pam.d/system-auth 2>/dev/null; echo '=== password-auth ==='; cat /etc/pam.d/password-auth 2>/dev/null ; } > "./${H}_SR-CR-1.5_PAM-Password-Stack.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.5_Pwquality.txt`
```bash
{ grep -vE '^\s*#|^\s*$' /etc/security/pwquality.conf 2>/dev/null; cat /etc/security/pwquality.conf.d/* 2>/dev/null ; } > "./${H}_SR-CR-1.5_Pwquality.txt" 2>&1
```

### SR 1.6 - Wireless access management

**Output:** `<HOST>_SR-1.6_Wireless-Interfaces.txt`
```bash
{ nmcli -f DEVICE,TYPE,STATE device status 2>/dev/null; echo '==='; iw dev 2>/dev/null ; } > "./${H}_SR-1.6_Wireless-Interfaces.txt" 2>&1
```

**Output:** `<HOST>_SR-1.6_RFKill.txt`
```bash
{ rfkill list 2>/dev/null ; } > "./${H}_SR-1.6_RFKill.txt" 2>&1
```

**Output:** `<HOST>_SR-1.6_Bluetooth.txt`
```bash
{ rfkill list bluetooth 2>/dev/null; bluetoothctl show 2>/dev/null; hciconfig -a 2>/dev/null ; } > "./${H}_SR-1.6_Bluetooth.txt" 2>&1
```

**Output:** `<HOST>_SR-1.6_WWAN-and-USB-Radios.txt`
```bash
{ lsusb 2>/dev/null; echo '==='; mmcli -L 2>/dev/null ; } > "./${H}_SR-1.6_WWAN-and-USB-Radios.txt" 2>&1
```

### SR/CR 1.7 - Strength of password-based authentication

**Output:** `<HOST>_SR-CR-1.7_Pwquality-Policy.txt`
```bash
{ grep -vE '^\s*#|^\s*$' /etc/security/pwquality.conf 2>/dev/null; cat /etc/security/pwquality.conf.d/* 2>/dev/null ; } > "./${H}_SR-CR-1.7_Pwquality-Policy.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.7_Login-Defs-Length.txt`
```bash
{ grep -E '^(PASS_MIN_LEN|PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE)' /etc/login.defs 2>/dev/null ; } > "./${H}_SR-CR-1.7_Login-Defs-Length.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.7_AD-SSSD-Policy.txt`
```bash
{ grep -vE '^\s*#|^\s*$' /etc/sssd/sssd.conf 2>/dev/null ; } > "./${H}_SR-CR-1.7_AD-SSSD-Policy.txt" 2>&1
```

### SR/CR 1.8 - Public key infrastructure (PKI) certificates

**Output:** `<HOST>_SR-CR-1.8_Trusted-CA-Store.txt`
```bash
{ trust list 2>/dev/null | grep -iE 'label|type' | head -200; echo '==='; ls -1 /etc/ssl/certs 2>/dev/null | head; ls -1 /etc/pki/tls/certs 2>/dev/null ; } > "./${H}_SR-CR-1.8_Trusted-CA-Store.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.8_Host-Certificates.txt`
```bash
{ for c in /etc/ssl/certs/ssl-cert-snakeoil.pem /etc/pki/tls/certs/localhost.crt /etc/ssl/localcerts/*.pem; do [ -f "$c" ] && echo "== $c" && openssl x509 -in "$c" -noout -subject -issuer -dates -fingerprint 2>/dev/null; done ; } > "./${H}_SR-CR-1.8_Host-Certificates.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.8_SSH-Host-Key-Fingerprints.txt`
```bash
{ for k in /etc/ssh/ssh_host_*_key.pub; do [ -f "$k" ] && echo "== $k" && ssh-keygen -lf "$k" 2>/dev/null; done ; } > "./${H}_SR-CR-1.8_SSH-Host-Key-Fingerprints.txt" 2>&1
```

### SR/CR 1.9 - Strength of public key-based authentication

**Output:** `<HOST>_SR-CR-1.9_SSH-Crypto.txt`
```bash
{ sshd -T 2>/dev/null | grep -Ei 'ciphers|macs|kexalgorithms|hostkeyalgorithms|pubkeyacceptedalgorithms|hostbasedacceptedalgorithms' ; } > "./${H}_SR-CR-1.9_SSH-Crypto.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.9_System-Crypto-Policy.txt`
```bash
{ update-crypto-policies --show 2>/dev/null; cat /etc/crypto-policies/config 2>/dev/null ; } > "./${H}_SR-CR-1.9_System-Crypto-Policy.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.9_OpenSSL-Ciphers.txt`
```bash
{ openssl version 2>/dev/null; openssl ciphers -v 'DEFAULT' 2>/dev/null | awk '{print $1,$2,$3}' ; } > "./${H}_SR-CR-1.9_OpenSSL-Ciphers.txt" 2>&1
```

### SR/CR 1.10 - Authenticator feedback

**Output:** `<HOST>_SR-CR-1.10_Sudo-Pwfeedback.txt`
```bash
{ grep -riE 'pwfeedback' /etc/sudoers /etc/sudoers.d 2>/dev/null; echo '(no output = password feedback off, the secure default)' ; } > "./${H}_SR-CR-1.10_Sudo-Pwfeedback.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.10_PAM-Unix.txt`
```bash
{ grep -rilE 'pam_unix|pam_pwquality' /etc/pam.d 2>/dev/null ; } > "./${H}_SR-CR-1.10_PAM-Unix.txt" 2>&1
```

### SR/CR 1.11 - Unsuccessful login attempts

**Output:** `<HOST>_SR-CR-1.11_Faillock-Config.txt`
```bash
{ grep -vE '^\s*#|^\s*$' /etc/security/faillock.conf 2>/dev/null; echo '==='; grep -riE 'pam_faillock|pam_tally2|pam_faildelay' /etc/pam.d 2>/dev/null ; } > "./${H}_SR-CR-1.11_Faillock-Config.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.11_Current-Faillock.txt`
```bash
{ faillock 2>/dev/null ; } > "./${H}_SR-CR-1.11_Current-Faillock.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.11_Failed-Logins.txt`
```bash
{ lastb -n 200 2>/dev/null ; } > "./${H}_SR-CR-1.11_Failed-Logins.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.11_Journal-Auth-Failures.txt`
```bash
{ journalctl -g 'authentication failure|Failed password|invalid user' --no-pager 2>/dev/null | tail -200 ; } > "./${H}_SR-CR-1.11_Journal-Auth-Failures.txt" 2>&1
```

### SR/CR 1.12 - System use notification

**Output:** `<HOST>_SR-CR-1.12_Login-Banners.txt`
```bash
{ echo '== /etc/issue'; cat /etc/issue 2>/dev/null; echo '== /etc/issue.net'; cat /etc/issue.net 2>/dev/null; echo '== /etc/motd'; cat /etc/motd 2>/dev/null ; } > "./${H}_SR-CR-1.12_Login-Banners.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-1.12_SSH-Banner.txt`
```bash
{ sshd -T 2>/dev/null | grep -i banner ; } > "./${H}_SR-CR-1.12_SSH-Banner.txt" 2>&1
```

### SR 1.13 - Access via untrusted networks

**Output:** `<HOST>_SR-1.13_SSH-Exposure.txt`
```bash
{ sshd -T 2>/dev/null | grep -Ei 'listenaddress|^port |permitrootlogin|allowtcpforwarding|gatewayports|x11forwarding' ; } > "./${H}_SR-1.13_SSH-Exposure.txt" 2>&1
```

**Output:** `<HOST>_SR-1.13_Listening-Services.txt`
```bash
{ ss -tulpnH 2>/dev/null | sort ; } > "./${H}_SR-1.13_Listening-Services.txt" 2>&1
```

**Output:** `<HOST>_SR-1.13_Remote-Access-Firewall.txt`
```bash
{ nft list ruleset 2>/dev/null | grep -E 'dport (22|3389|5900|5985|5986)'; echo '==='; iptables -S 2>/dev/null | grep -E 'dport (22|3389|5900)' ; } > "./${H}_SR-1.13_Remote-Access-Firewall.txt" 2>&1
```

**Output:** `<HOST>_SR-1.13_VPN-Tunnels.txt`
```bash
{ wg show all 2>/dev/null; echo '==='; nmcli -t -f NAME,TYPE connection show 2>/dev/null | grep -i vpn; ip -s xfrm policy 2>/dev/null ; } > "./${H}_SR-1.13_VPN-Tunnels.txt" 2>&1
```

### CR 1.14 - Strength of symmetric key-based authentication

**Output:** `<HOST>_CR-1.14_Kerberos-Config.txt`
```bash
{ grep -vE '^\s*#' /etc/krb5.conf 2>/dev/null; echo '== keytab principals =='; klist -k 2>/dev/null ; } > "./${H}_CR-1.14_Kerberos-Config.txt" 2>&1
```

**Output:** `<HOST>_CR-1.14_IPsec-PSK-Presence.txt`
```bash
{ grep -rilE 'psk|secret' /etc/ipsec.secrets /etc/swanctl 2>/dev/null; echo '(presence only - PSK values are never collected)' ; } > "./${H}_CR-1.14_IPsec-PSK-Presence.txt" 2>&1
```

## FR 2 - Use Control (UC)

### SR/CR 2.1 - Authorization enforcement

**Output:** `<HOST>_SR-CR-2.1_MAC-Status.txt`
```bash
{ sestatus 2>/dev/null; echo '==='; aa-status 2>/dev/null | head -40 ; } > "./${H}_SR-CR-2.1_MAC-Status.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.1_Sudoers-and-Polkit.txt`
```bash
{ cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null; echo '== polkit =='; ls -1 /etc/polkit-1/rules.d /etc/polkit-1/localauthority 2>/dev/null ; } > "./${H}_SR-CR-2.1_Sudoers-and-Polkit.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.1_Sensitive-File-Perms.txt`
```bash
{ ls -l /etc/shadow /etc/gshadow /etc/passwd /etc/group /etc/sudoers 2>/dev/null; ls -ld /etc/sudoers.d 2>/dev/null ; } > "./${H}_SR-CR-2.1_Sensitive-File-Perms.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.1_SELinux-Booleans.txt`
```bash
{ getsebool -a 2>/dev/null ; } > "./${H}_SR-CR-2.1_SELinux-Booleans.txt" 2>&1
```

### SR/CR 2.2 - Wireless use control

**Output:** `<HOST>_SR-CR-2.2_Radio-State.txt`
```bash
{ nmcli radio all 2>/dev/null; echo '==='; rfkill list 2>/dev/null ; } > "./${H}_SR-CR-2.2_Radio-State.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.2_WiFi-Profiles.txt`
```bash
{ nmcli -f NAME,TYPE connection show 2>/dev/null | grep -i wifi; echo '== profile files (names only) =='; ls -1 /etc/NetworkManager/system-connections 2>/dev/null ; } > "./${H}_SR-CR-2.2_WiFi-Profiles.txt" 2>&1
```

### SR 2.3 - Use control for portable & mobile devices

**Output:** `<HOST>_SR-2.3_USB-Storage-Module.txt`
```bash
{ lsmod 2>/dev/null | grep -E 'usb_storage|uas'; echo '==='; grep -riE 'usb-storage|install usb_storage|blacklist usb' /etc/modprobe.d 2>/dev/null ; } > "./${H}_SR-2.3_USB-Storage-Module.txt" 2>&1
```

**Output:** `<HOST>_SR-2.3_USBGuard.txt`
```bash
{ usbguard list-rules 2>/dev/null; echo '==='; usbguard list-devices 2>/dev/null ; } > "./${H}_SR-2.3_USBGuard.txt" 2>&1
```

**Output:** `<HOST>_SR-2.3_Removable-Media.txt`
```bash
{ lsblk -o NAME,TYPE,RM,MOUNTPOINT,FSTYPE,SIZE 2>/dev/null; echo '==='; findmnt -t vfat,exfat,ntfs 2>/dev/null ; } > "./${H}_SR-2.3_Removable-Media.txt" 2>&1
```

**Output:** `<HOST>_SR-2.3_Automount-Policy.txt`
```bash
{ systemctl is-enabled udisks2 2>/dev/null; gsettings get org.gnome.desktop.media-handling automount 2>/dev/null ; } > "./${H}_SR-2.3_Automount-Policy.txt" 2>&1
```

### SR/HDR 2.4 - Mobile code

**Output:** `<HOST>_SR-HDR-2.4_Interpreters-Present.txt`
```bash
{ for b in java python3 node nodejs perl ruby php; do command -v $b >/dev/null 2>&1 && printf '%s: %s\n' "$b" "$($b --version 2>&1 | head -1)"; done ; } > "./${H}_SR-HDR-2.4_Interpreters-Present.txt" 2>&1
```

**Output:** `<HOST>_SR-HDR-2.4_Browsers-Present.txt`
```bash
{ for b in firefox firefox-esr google-chrome chromium chromium-browser; do command -v $b >/dev/null 2>&1 && echo "present: $b"; done ; } > "./${H}_SR-HDR-2.4_Browsers-Present.txt" 2>&1
```

**Output:** `<HOST>_SR-HDR-2.4_NX-Execute-Disable.txt`
```bash
{ grep -m1 -i flags /proc/cpuinfo | tr ' ' '\n' | grep -w nx; echo '==='; dmesg 2>/dev/null | grep -i 'execute disable\|NX (Execute Disable)' | head ; } > "./${H}_SR-HDR-2.4_NX-Execute-Disable.txt" 2>&1
```

### SR/CR 2.5 - Session lock

**Output:** `<HOST>_SR-CR-2.5_GUI-Screen-Lock.txt`
```bash
{ gsettings get org.gnome.desktop.screensaver lock-enabled 2>/dev/null; gsettings get org.gnome.desktop.session idle-delay 2>/dev/null ; } > "./${H}_SR-CR-2.5_GUI-Screen-Lock.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.5_Shell-TMOUT.txt`
```bash
{ grep -riE 'TMOUT' /etc/profile /etc/profile.d /etc/bash.bashrc 2>/dev/null ; } > "./${H}_SR-CR-2.5_Shell-TMOUT.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.5_SSH-Idle-Timeout.txt`
```bash
{ sshd -T 2>/dev/null | grep -Ei 'clientaliveinterval|clientalivecountmax|logingracetime' ; } > "./${H}_SR-CR-2.5_SSH-Idle-Timeout.txt" 2>&1
```

### SR/CR 2.6 - Remote session termination

**Output:** `<HOST>_SR-CR-2.6_SSH-Alive-Settings.txt`
```bash
{ sshd -T 2>/dev/null | grep -Ei 'clientaliveinterval|clientalivecountmax' ; } > "./${H}_SR-CR-2.6_SSH-Alive-Settings.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.6_Active-Sessions.txt`
```bash
{ loginctl list-sessions --no-pager 2>/dev/null; echo '==='; who ; } > "./${H}_SR-CR-2.6_Active-Sessions.txt" 2>&1
```

### SR/CR 2.7 - Concurrent session control

**Output:** `<HOST>_SR-CR-2.7_MaxLogins-Limits.txt`
```bash
{ grep -riE 'maxlogins|maxsyslogins' /etc/security/limits.conf /etc/security/limits.d 2>/dev/null ; } > "./${H}_SR-CR-2.7_MaxLogins-Limits.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.7_SSH-Max-Sessions.txt`
```bash
{ sshd -T 2>/dev/null | grep -Ei 'maxsessions|maxstartups' ; } > "./${H}_SR-CR-2.7_SSH-Max-Sessions.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.7_PAM-Limits-Loaded.txt`
```bash
{ grep -ril 'pam_limits' /etc/pam.d 2>/dev/null ; } > "./${H}_SR-CR-2.7_PAM-Limits-Loaded.txt" 2>&1
```

### SR/CR 2.8 - Auditable events

**Output:** `<HOST>_SR-CR-2.8_Auditd-Status.txt`
```bash
{ systemctl is-active auditd 2>/dev/null; echo '==='; auditctl -s 2>/dev/null ; } > "./${H}_SR-CR-2.8_Auditd-Status.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.8_Audit-Rules.txt`
```bash
{ auditctl -l 2>/dev/null; echo '== rules.d =='; cat /etc/audit/rules.d/*.rules 2>/dev/null; cat /etc/audit/audit.rules 2>/dev/null ; } > "./${H}_SR-CR-2.8_Audit-Rules.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.8_Journald-Config.txt`
```bash
{ grep -vE '^\s*#|^\s*$' /etc/systemd/journald.conf 2>/dev/null ; } > "./${H}_SR-CR-2.8_Journald-Config.txt" 2>&1
```

### SR/CR 2.9 - Audit storage capacity

**Output:** `<HOST>_SR-CR-2.9_Auditd-Space-Config.txt`
```bash
{ grep -E '^(max_log_file|num_logs|max_log_file_action|space_left|space_left_action|admin_space_left|admin_space_left_action|disk_full_action)' /etc/audit/auditd.conf 2>/dev/null ; } > "./${H}_SR-CR-2.9_Auditd-Space-Config.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.9_Journald-Limits.txt`
```bash
{ grep -E 'SystemMaxUse|SystemKeepFree|RuntimeMaxUse|MaxRetentionSec|Storage' /etc/systemd/journald.conf 2>/dev/null ; } > "./${H}_SR-CR-2.9_Journald-Limits.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.9_Log-Partition-Usage.txt`
```bash
{ df -h /var/log /var/log/audit 2>/dev/null; echo '==='; du -sh /var/log/audit 2>/dev/null ; } > "./${H}_SR-CR-2.9_Log-Partition-Usage.txt" 2>&1
```

### SR/CR 2.10 - Response to audit processing failures

**Output:** `<HOST>_SR-CR-2.10_Auditd-Failure-Actions.txt`
```bash
{ grep -E '^(disk_full_action|disk_error_action|admin_space_left_action|space_left_action|max_log_file_action)' /etc/audit/auditd.conf 2>/dev/null ; } > "./${H}_SR-CR-2.10_Auditd-Failure-Actions.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.10_Audit-Failure-State.txt`
```bash
{ auditctl -s 2>/dev/null ; } > "./${H}_SR-CR-2.10_Audit-Failure-State.txt" 2>&1
```

### SR/CR 2.11 - Timestamps

**Output:** `<HOST>_SR-CR-2.11_Time-Sync-Status.txt`
```bash
{ timedatectl status 2>/dev/null; echo '==='; timedatectl show-timesync 2>/dev/null ; } > "./${H}_SR-CR-2.11_Time-Sync-Status.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.11_NTP-Sources.txt`
```bash
{ chronyc sources 2>/dev/null; chronyc tracking 2>/dev/null; ntpq -p 2>/dev/null ; } > "./${H}_SR-CR-2.11_NTP-Sources.txt" 2>&1
```

### SR/CR 2.12 - Non-repudiation

**Output:** `<HOST>_SR-CR-2.12_Audit-Immutable-and-Login-UID.txt`
```bash
{ auditctl -s 2>/dev/null | grep -iE 'enabled|backlog'; echo '==='; grep -rE '^-e 2|loginuid|immutable' /etc/audit/rules.d /etc/audit/audit.rules 2>/dev/null ; } > "./${H}_SR-CR-2.12_Audit-Immutable-and-Login-UID.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-2.12_User-Attribution.txt`
```bash
{ ausearch -m USER_LOGIN -ts today 2>/dev/null | tail -60; echo '==='; last -n 50 2>/dev/null ; } > "./${H}_SR-CR-2.12_User-Attribution.txt" 2>&1
```

### HDR 2.13 - Use of physical diagnostic & test interfaces

**Output:** `<HOST>_HDR-2.13_Serial-Consoles.txt`
```bash
{ systemctl list-units 'serial-getty*' --all --no-pager 2>/dev/null; echo '==='; grep -riE 'ttyS|ttyUSB|console=' /etc/default/grub /proc/cmdline 2>/dev/null ; } > "./${H}_HDR-2.13_Serial-Consoles.txt" 2>&1
```

**Output:** `<HOST>_HDR-2.13_USB-and-PCI-Devices.txt`
```bash
{ lsusb 2>/dev/null; echo '==='; lspci 2>/dev/null ; } > "./${H}_HDR-2.13_USB-and-PCI-Devices.txt" 2>&1
```

**Output:** `<HOST>_HDR-2.13_Kernel-Debug-Interfaces.txt`
```bash
{ ls -ld /sys/kernel/debug 2>/dev/null; grep -iE 'kgdb|kdb|nokaslr' /proc/cmdline 2>/dev/null ; } > "./${H}_HDR-2.13_Kernel-Debug-Interfaces.txt" 2>&1
```

## FR 3 - System Integrity (SI)

### SR/CR 3.1 - Communication integrity

**Output:** `<HOST>_SR-CR-3.1_SSH-Integrity.txt`
```bash
{ sshd -T 2>/dev/null | grep -Ei 'macs|ciphers|kexalgorithms' ; } > "./${H}_SR-CR-3.1_SSH-Integrity.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.1_IPsec-AH-ESP.txt`
```bash
{ ip xfrm policy 2>/dev/null; echo '==='; swanctl --list-conns 2>/dev/null ; } > "./${H}_SR-CR-3.1_IPsec-AH-ESP.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.1_Crypto-Policy.txt`
```bash
{ update-crypto-policies --show 2>/dev/null ; } > "./${H}_SR-CR-3.1_Crypto-Policy.txt" 2>&1
```

### SR/HDR 3.2 - Protection from malicious code

**Output:** `<HOST>_SR-HDR-3.2_AV-EDR-Service.txt`
```bash
{ systemctl list-units --type=service --all --no-pager 2>/dev/null | grep -Ei 'clamav|clamd|sophos|mdatp|falcon|crowdstrike|defender|eset|sentinel|cb|carbonblack' ; } > "./${H}_SR-HDR-3.2_AV-EDR-Service.txt" 2>&1
```

**Output:** `<HOST>_SR-HDR-3.2_Defender-Health.txt`
```bash
{ mdatp health 2>/dev/null ; } > "./${H}_SR-HDR-3.2_Defender-Health.txt" 2>&1
```

**Output:** `<HOST>_SR-HDR-3.2_ClamAV-Status.txt`
```bash
{ systemctl is-active clamav-freshclam clamav-daemon 2>/dev/null; freshclam --version 2>/dev/null ; } > "./${H}_SR-HDR-3.2_ClamAV-Status.txt" 2>&1
```

**Output:** `<HOST>_SR-HDR-3.2_Exec-Restrictions.txt`
```bash
{ mount 2>/dev/null | grep -E 'noexec|nosuid|nodev'; echo '==='; aa-status 2>/dev/null | head; sestatus 2>/dev/null ; } > "./${H}_SR-HDR-3.2_Exec-Restrictions.txt" 2>&1
```

### SR/CR 3.3 - Security functionality verification

**Output:** `<HOST>_SR-CR-3.3_Security-Services-Active.txt`
```bash
{ systemctl is-active auditd firewalld nftables apparmor 2>/dev/null; echo '==='; sestatus 2>/dev/null ; } > "./${H}_SR-CR-3.3_Security-Services-Active.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.3_Kernel-Lockdown.txt`
```bash
{ cat /sys/kernel/security/lockdown 2>/dev/null; sysctl kernel.lockdown 2>/dev/null ; } > "./${H}_SR-CR-3.3_Kernel-Lockdown.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.3_Integrity-Tools-Present.txt`
```bash
{ command -v aide rkhunter chkrootkit 2>/dev/null ; } > "./${H}_SR-CR-3.3_Integrity-Tools-Present.txt" 2>&1
```

### SR/CR 3.4 - Software & information integrity

**Output:** `<HOST>_SR-CR-3.4_AIDE-Status.txt`
```bash
{ systemctl list-timers '*aide*' --no-pager 2>/dev/null; aide --version 2>/dev/null; ls -l /var/lib/aide 2>/dev/null ; } > "./${H}_SR-CR-3.4_AIDE-Status.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.4_Package-Verify-DEB.txt`
```bash
{ dpkg --verify 2>/dev/null | head -200 ; } > "./${H}_SR-CR-3.4_Package-Verify-DEB.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.4_Package-Verify-RPM.txt`
```bash
{ rpm -Va 2>/dev/null | head -200 ; } > "./${H}_SR-CR-3.4_Package-Verify-RPM.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.4_IMA-Policy.txt`
```bash
{ cat /sys/kernel/security/ima/policy 2>/dev/null; grep -i ima /proc/cmdline 2>/dev/null ; } > "./${H}_SR-CR-3.4_IMA-Policy.txt" 2>&1
```

### SR/CR 3.5 - Input validation

**Output:** `<HOST>_SR-CR-3.5_Network-Input-Sysctls.txt`
```bash
{ sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.all.accept_source_route net.ipv4.conf.all.accept_redirects net.ipv4.icmp_echo_ignore_broadcasts net.ipv4.conf.all.log_martians 2>/dev/null ; } > "./${H}_SR-CR-3.5_Network-Input-Sysctls.txt" 2>&1
```

### SR/CR 3.6 - Deterministic output

**Output:** `<HOST>_SR-CR-3.6_Watchdog.txt`
```bash
{ wdctl 2>/dev/null; grep -i runtimewatchdog /etc/systemd/system.conf 2>/dev/null ; } > "./${H}_SR-CR-3.6_Watchdog.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.6_Service-Restart-Policy.txt`
```bash
{ systemctl show '*.service' --property=Id,Restart --no-pager 2>/dev/null | paste -sd' \n' - | grep -i 'Restart=on\|Restart=always' | head ; } > "./${H}_SR-CR-3.6_Service-Restart-Policy.txt" 2>&1
```

### SR/CR 3.7 - Error handling

**Output:** `<HOST>_SR-CR-3.7_Core-Dump-Policy.txt`
```bash
{ sysctl kernel.core_pattern fs.suid_dumpable 2>/dev/null; echo '==='; grep -vE '^\s*#|^\s*$' /etc/systemd/coredump.conf 2>/dev/null; grep -riE 'core' /etc/security/limits.conf /etc/security/limits.d 2>/dev/null ; } > "./${H}_SR-CR-3.7_Core-Dump-Policy.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.7_Recent-Crashes.txt`
```bash
{ coredumpctl list 2>/dev/null | tail -20 ; } > "./${H}_SR-CR-3.7_Recent-Crashes.txt" 2>&1
```

### SR/CR 3.8 - Session integrity

**Output:** `<HOST>_SR-CR-3.8_SSH-Rekey-and-Keepalive.txt`
```bash
{ sshd -T 2>/dev/null | grep -Ei 'rekeylimit|tcpkeepalive|clientaliveinterval' ; } > "./${H}_SR-CR-3.8_SSH-Rekey-and-Keepalive.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.8_TCP-Hardening.txt`
```bash
{ sysctl net.ipv4.tcp_syncookies net.ipv4.tcp_timestamps net.ipv4.tcp_rfc1337 2>/dev/null ; } > "./${H}_SR-CR-3.8_TCP-Hardening.txt" 2>&1
```

### SR/CR 3.9 - Protection of audit information

**Output:** `<HOST>_SR-CR-3.9_Audit-Log-Perms.txt`
```bash
{ ls -l /var/log/audit 2>/dev/null; stat -c '%A %U %G %n' /var/log/audit/audit.log 2>/dev/null ; } > "./${H}_SR-CR-3.9_Audit-Log-Perms.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.9_Audit-Immutable-Flag.txt`
```bash
{ auditctl -s 2>/dev/null | grep -i enabled; grep -r '^-e 2' /etc/audit/rules.d 2>/dev/null ; } > "./${H}_SR-CR-3.9_Audit-Immutable-Flag.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.9_Journal-Perms-and-Seal.txt`
```bash
{ grep -iE 'Seal|Storage|ForwardToSyslog' /etc/systemd/journald.conf 2>/dev/null; ls -ld /var/log/journal 2>/dev/null ; } > "./${H}_SR-CR-3.9_Journal-Perms-and-Seal.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-3.9_Remote-Log-Forwarding.txt`
```bash
{ grep -rhvE '^\s*#|^\s*$' /etc/rsyslog.conf /etc/rsyslog.d 2>/dev/null | grep -E '@' ; } > "./${H}_SR-CR-3.9_Remote-Log-Forwarding.txt" 2>&1
```

### HDR 3.10 - Support for updates

**Output:** `<HOST>_HDR-3.10_OS-and-Kernel-Version.txt`
```bash
{ grep -E '^(VERSION|PRETTY_NAME)' /etc/os-release 2>/dev/null; uname -r ; } > "./${H}_HDR-3.10_OS-and-Kernel-Version.txt" 2>&1
```

**Output:** `<HOST>_HDR-3.10_Available-Updates-DEB.txt`
```bash
{ apt-get -s upgrade 2>/dev/null | grep -E '^Inst' | head -200 ; } > "./${H}_HDR-3.10_Available-Updates-DEB.txt" 2>&1
```

**Output:** `<HOST>_HDR-3.10_Available-Updates-RPM.txt`
```bash
{ dnf -q check-update 2>/dev/null | tail -200; yum -q check-update 2>/dev/null | tail -200 ; } > "./${H}_HDR-3.10_Available-Updates-RPM.txt" 2>&1
```

**Output:** `<HOST>_HDR-3.10_Auto-Update-Config.txt`
```bash
{ cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; systemctl is-enabled unattended-upgrades dnf-automatic.timer 2>/dev/null ; } > "./${H}_HDR-3.10_Auto-Update-Config.txt" 2>&1
```

**Output:** `<HOST>_HDR-3.10_Repo-Signature-Checks.txt`
```bash
{ apt-config dump 2>/dev/null | grep -i 'AllowUnauthenticated'; grep -rE 'gpgcheck|repo_gpgcheck' /etc/yum.repos.d /etc/dnf/dnf.conf 2>/dev/null ; } > "./${H}_HDR-3.10_Repo-Signature-Checks.txt" 2>&1
```

### HDR 3.11 - Physical tamper resistance & detection

**Output:** `<HOST>_HDR-3.11_Chassis-Intrusion.txt`
```bash
{ dmidecode -t chassis 2>/dev/null | grep -iE 'type|lock|state|security' ; } > "./${H}_HDR-3.11_Chassis-Intrusion.txt" 2>&1
```

**Output:** `<HOST>_HDR-3.11_Intrusion-Kernel-Logs.txt`
```bash
{ journalctl -k 2>/dev/null | grep -iE 'intrusion|chassis|tamper' | tail ; } > "./${H}_HDR-3.11_Intrusion-Kernel-Logs.txt" 2>&1
```

### HDR 3.12 - Provisioning product supplier roots of trust

**Output:** `<HOST>_HDR-3.12_Secure-Boot-Keys.txt`
```bash
{ mokutil --sb-state 2>/dev/null; echo '== PK =='; mokutil --pk 2>/dev/null | grep -iE 'Subject|Issuer' | head; echo '== KEK =='; mokutil --kek 2>/dev/null | grep -iE 'Subject|Issuer' | head ; } > "./${H}_HDR-3.12_Secure-Boot-Keys.txt" 2>&1
```

**Output:** `<HOST>_HDR-3.12_TPM-Properties.txt`
```bash
{ tpm2_getcap properties-fixed 2>/dev/null | head -40; cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null ; } > "./${H}_HDR-3.12_TPM-Properties.txt" 2>&1
```

### HDR 3.13 - Provisioning asset owner roots of trust

**Output:** `<HOST>_HDR-3.13_Enrolled-MOK.txt`
```bash
{ mokutil --list-enrolled 2>/dev/null | grep -iE 'Subject|Issuer' | head -60; mokutil --list-new 2>/dev/null ; } > "./${H}_HDR-3.13_Enrolled-MOK.txt" 2>&1
```

**Output:** `<HOST>_HDR-3.13_Owner-CA-Anchors.txt`
```bash
{ ls -l /etc/pki/ca-trust/source/anchors 2>/dev/null; ls -l /usr/local/share/ca-certificates 2>/dev/null ; } > "./${H}_HDR-3.13_Owner-CA-Anchors.txt" 2>&1
```

**Output:** `<HOST>_HDR-3.13_LUKS-Keyslots-Metadata.txt`
```bash
{ for d in $(lsblk -lnpo NAME,FSTYPE 2>/dev/null | awk '$2=="crypto_LUKS"{print $1}'); do echo "== $d"; cryptsetup luksDump "$d" 2>/dev/null | grep -iE 'Version|Cipher|Keyslot|PBKDF|Tokens'; done ; } > "./${H}_HDR-3.13_LUKS-Keyslots-Metadata.txt" 2>&1
```

### HDR 3.14 - Integrity of the boot process

**Output:** `<HOST>_HDR-3.14_Secure-Boot-State.txt`
```bash
{ mokutil --sb-state 2>/dev/null; bootctl status 2>/dev/null | grep -iE 'secure boot|tpm' ; } > "./${H}_HDR-3.14_Secure-Boot-State.txt" 2>&1
```

**Output:** `<HOST>_HDR-3.14_SecureBoot-EFI-Var.txt`
```bash
{ od -An -t u1 /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null ; } > "./${H}_HDR-3.14_SecureBoot-EFI-Var.txt" 2>&1
```

**Output:** `<HOST>_HDR-3.14_Boot-Cmdline-and-Lockdown.txt`
```bash
{ cat /proc/cmdline 2>/dev/null; cat /sys/kernel/security/lockdown 2>/dev/null ; } > "./${H}_HDR-3.14_Boot-Cmdline-and-Lockdown.txt" 2>&1
```

**Output:** `<HOST>_HDR-3.14_dm-verity-and-IMA.txt`
```bash
{ veritysetup status 2>/dev/null; grep -i ima /proc/cmdline 2>/dev/null; cat /sys/kernel/security/ima/policy 2>/dev/null ; } > "./${H}_HDR-3.14_dm-verity-and-IMA.txt" 2>&1
```

## FR 4 - Data Confidentiality (DC)

### SR/CR 4.1 - Information confidentiality

**Output:** `<HOST>_SR-CR-4.1_Disk-Encryption.txt`
```bash
{ lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT,SIZE 2>/dev/null; echo '== LUKS =='; for d in $(lsblk -lnpo NAME,FSTYPE 2>/dev/null | awk '$2=="crypto_LUKS"{print $1}'); do echo "$d"; cryptsetup status "$(basename "$d")" 2>/dev/null; done ; } > "./${H}_SR-CR-4.1_Disk-Encryption.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-4.1_Swap-Encryption.txt`
```bash
{ swapon --show 2>/dev/null; grep -i swap /etc/crypttab 2>/dev/null ; } > "./${H}_SR-CR-4.1_Swap-Encryption.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-4.1_In-Transit-Crypto.txt`
```bash
{ sshd -T 2>/dev/null | grep -Ei 'ciphers|macs' ; } > "./${H}_SR-CR-4.1_In-Transit-Crypto.txt" 2>&1
```

### SR/CR 4.2 - Information persistence

**Output:** `<HOST>_SR-CR-4.2_Tmp-Handling.txt`
```bash
{ mount 2>/dev/null | grep -E '/tmp|/var/tmp'; systemctl is-enabled systemd-tmpfiles-clean.timer 2>/dev/null ; } > "./${H}_SR-CR-4.2_Tmp-Handling.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-4.2_Swappiness-and-Hibernate.txt`
```bash
{ sysctl vm.swappiness 2>/dev/null; grep -i resume /proc/cmdline 2>/dev/null ; } > "./${H}_SR-CR-4.2_Swappiness-and-Hibernate.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-4.2_Wipe-Policy.txt`
```bash
{ grep -riE 'shred|wipe|srm' /etc/cron.d /etc/cron.daily 2>/dev/null; echo '(V&V does not run shred/wipe; records policy only)' ; } > "./${H}_SR-CR-4.2_Wipe-Policy.txt" 2>&1
```

### SR/CR 4.3 - Use of cryptography

**Output:** `<HOST>_SR-CR-4.3_Crypto-Policy.txt`
```bash
{ update-crypto-policies --show 2>/dev/null; cat /etc/crypto-policies/config 2>/dev/null ; } > "./${H}_SR-CR-4.3_Crypto-Policy.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-4.3_FIPS-Mode.txt`
```bash
{ cat /proc/sys/crypto/fips_enabled 2>/dev/null; fips-mode-setup --check 2>/dev/null; openssl version -a 2>/dev/null | grep -i fips ; } > "./${H}_SR-CR-4.3_FIPS-Mode.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-4.3_Kernel-Crypto-Modules.txt`
```bash
{ grep -E 'name|driver' /proc/crypto 2>/dev/null | head -60 ; } > "./${H}_SR-CR-4.3_Kernel-Crypto-Modules.txt" 2>&1
```

## FR 5 - Restricted Data Flow (RDF)

### SR/CR 5.1 - Network segmentation

**Output:** `<HOST>_SR-CR-5.1_Interfaces-and-Addresses.txt`
```bash
{ ip -br addr 2>/dev/null; echo '==='; ip -br link 2>/dev/null ; } > "./${H}_SR-CR-5.1_Interfaces-and-Addresses.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-5.1_Routing-Table.txt`
```bash
{ ip route show table all 2>/dev/null ; } > "./${H}_SR-CR-5.1_Routing-Table.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-5.1_VLANs-and-Bridges.txt`
```bash
{ ip -d link show type vlan 2>/dev/null; bridge link show 2>/dev/null; nmcli -f NAME,TYPE connection show 2>/dev/null | grep -Ei 'vlan|bridge' ; } > "./${H}_SR-CR-5.1_VLANs-and-Bridges.txt" 2>&1
```

### SR 5.2 - Zone boundary protection

**Output:** `<HOST>_SR-5.2_NFTables-Ruleset.txt`
```bash
{ nft list ruleset 2>/dev/null ; } > "./${H}_SR-5.2_NFTables-Ruleset.txt" 2>&1
```

**Output:** `<HOST>_SR-5.2_IPTables-Rules.txt`
```bash
{ iptables -S 2>/dev/null; echo '== ip6 =='; ip6tables -S 2>/dev/null ; } > "./${H}_SR-5.2_IPTables-Rules.txt" 2>&1
```

**Output:** `<HOST>_SR-5.2_Firewalld-or-UFW.txt`
```bash
{ firewall-cmd --list-all-zones 2>/dev/null; firewall-cmd --get-active-zones 2>/dev/null; echo '== ufw =='; ufw status verbose 2>/dev/null ; } > "./${H}_SR-5.2_Firewalld-or-UFW.txt" 2>&1
```

**Output:** `<HOST>_SR-5.2_IP-Forwarding.txt`
```bash
{ sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding 2>/dev/null ; } > "./${H}_SR-5.2_IP-Forwarding.txt" 2>&1
```

### SR 5.3 - General-purpose person-to-person comms restrictions

**Output:** `<HOST>_SR-5.3_Mail-and-Messaging-Services.txt`
```bash
{ systemctl list-units --type=service --all --no-pager 2>/dev/null | grep -Ei 'postfix|sendmail|exim|dovecot|smtp|cyrus'; echo '==='; ss -tulpnH 2>/dev/null | grep -E ':25 |:587 |:143 |:993 ' ; } > "./${H}_SR-5.3_Mail-and-Messaging-Services.txt" 2>&1
```

**Output:** `<HOST>_SR-5.3_Comms-Clients-Present.txt`
```bash
{ command -v thunderbird evolution pidgin mutt 2>/dev/null ; } > "./${H}_SR-5.3_Comms-Clients-Present.txt" 2>&1
```

### SR 5.4 - Application partitioning

**Output:** `<HOST>_SR-5.4_Containers-and-Cgroups.txt`
```bash
{ systemd-cgls --no-pager 2>/dev/null | head -60; echo '==='; docker ps 2>/dev/null; podman ps 2>/dev/null ; } > "./${H}_SR-5.4_Containers-and-Cgroups.txt" 2>&1
```

**Output:** `<HOST>_SR-5.4_Service-Sandboxing.txt`
```bash
{ systemctl show '*.service' --property=Id,PrivateTmp,ProtectSystem,ProtectHome,NoNewPrivileges --no-pager 2>/dev/null | paste -sd' \n' - | head -160 ; } > "./${H}_SR-5.4_Service-Sandboxing.txt" 2>&1
```

## FR 6 - Timely Response to Events (TRE)

### SR/CR 6.1 - Audit log accessibility

**Output:** `<HOST>_SR-CR-6.1_Audit-Read-Tools.txt`
```bash
{ ls -l /var/log/audit/audit.log 2>/dev/null; command -v ausearch aureport 2>/dev/null; aureport --summary 2>/dev/null | head ; } > "./${H}_SR-CR-6.1_Audit-Read-Tools.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-6.1_Journal-Access-Groups.txt`
```bash
{ getfacl /var/log/journal 2>/dev/null; getent group systemd-journal adm 2>/dev/null ; } > "./${H}_SR-CR-6.1_Journal-Access-Groups.txt" 2>&1
```

### SR/CR 6.2 - Continuous monitoring

**Output:** `<HOST>_SR-CR-6.2_Log-Forwarding.txt`
```bash
{ systemctl is-active rsyslog systemd-journald 2>/dev/null; echo '==='; grep -rhvE '^\s*#|^\s*$' /etc/rsyslog.conf /etc/rsyslog.d 2>/dev/null | grep -E '@' ; } > "./${H}_SR-CR-6.2_Log-Forwarding.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-6.2_Audit-Dispatcher-Plugins.txt`
```bash
{ cat /etc/audit/plugins.d/*.conf 2>/dev/null; cat /etc/audisp/plugins.d/*.conf 2>/dev/null ; } > "./${H}_SR-CR-6.2_Audit-Dispatcher-Plugins.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-6.2_Monitoring-Agents.txt`
```bash
{ systemctl list-units --type=service --all --no-pager 2>/dev/null | grep -Ei 'auditbeat|filebeat|wazuh|osquery|splunk|nxlog|telegraf|zabbix|falcon|fluent' ; } > "./${H}_SR-CR-6.2_Monitoring-Agents.txt" 2>&1
```

## FR 7 - Resource Availability (RA)

### SR/CR 7.1 - Denial of service protection

**Output:** `<HOST>_SR-CR-7.1_DoS-Sysctls.txt`
```bash
{ sysctl net.ipv4.tcp_syncookies net.ipv4.tcp_max_syn_backlog net.ipv4.icmp_echo_ignore_broadcasts net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.accept_source_route 2>/dev/null ; } > "./${H}_SR-CR-7.1_DoS-Sysctls.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.1_Firewall-Rate-Limits.txt`
```bash
{ nft list ruleset 2>/dev/null | grep -iE 'limit|ct count|ct state' ; } > "./${H}_SR-CR-7.1_Firewall-Rate-Limits.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.1_Fail2ban.txt`
```bash
{ systemctl is-active fail2ban 2>/dev/null; fail2ban-client status 2>/dev/null ; } > "./${H}_SR-CR-7.1_Fail2ban.txt" 2>&1
```

### SR/CR 7.2 - Resource management

**Output:** `<HOST>_SR-CR-7.2_Limits-Config.txt`
```bash
{ grep -rhvE '^\s*#|^\s*$' /etc/security/limits.conf /etc/security/limits.d 2>/dev/null ; } > "./${H}_SR-CR-7.2_Limits-Config.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.2_Systemd-Resource-Caps.txt`
```bash
{ systemctl show '*.service' --property=Id,CPUQuota,MemoryMax,TasksMax --no-pager 2>/dev/null | paste -sd' \n' - | head -160 ; } > "./${H}_SR-CR-7.2_Systemd-Resource-Caps.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.2_Current-Utilization.txt`
```bash
{ uptime; echo '==='; free -h; echo '==='; top -b -n1 2>/dev/null | head -20 ; } > "./${H}_SR-CR-7.2_Current-Utilization.txt" 2>&1
```

### SR/CR 7.3 - Control system backup

**Output:** `<HOST>_SR-CR-7.3_Backup-Tooling.txt`
```bash
{ systemctl list-units --type=service --type=timer --all --no-pager 2>/dev/null | grep -Ei 'backup|borg|restic|bacula|amanda|duplicati|rsnapshot|veeam'; command -v borg restic bacula-fd 2>/dev/null ; } > "./${H}_SR-CR-7.3_Backup-Tooling.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.3_Backup-Schedule.txt`
```bash
{ systemctl list-timers --all --no-pager 2>/dev/null | grep -Ei 'backup|borg|restic'; crontab -l 2>/dev/null | grep -Ei 'backup|borg|restic|rsync' ; } > "./${H}_SR-CR-7.3_Backup-Schedule.txt" 2>&1
```

### SR/CR 7.4 - Control system recovery & reconstitution

**Output:** `<HOST>_SR-CR-7.4_Boot-Entries.txt`
```bash
{ ls -l /boot 2>/dev/null; grep -E 'menuentry ' /boot/grub/grub.cfg /boot/grub2/grub.cfg 2>/dev/null | head; bootctl list 2>/dev/null ; } > "./${H}_SR-CR-7.4_Boot-Entries.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.4_Snapshots-and-LVM.txt`
```bash
{ snapper list 2>/dev/null; timeshift --list 2>/dev/null; lvs 2>/dev/null ; } > "./${H}_SR-CR-7.4_Snapshots-and-LVM.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.4_Recovery-Targets.txt`
```bash
{ systemctl get-default 2>/dev/null; ls -l /lib/systemd/system/rescue.target /lib/systemd/system/emergency.target 2>/dev/null ; } > "./${H}_SR-CR-7.4_Recovery-Targets.txt" 2>&1
```

### SR 7.5 - Emergency power

**Output:** `<HOST>_SR-7.5_UPS-Service.txt`
```bash
{ systemctl is-active nut-server nut-monitor apcupsd 2>/dev/null; upsc -l 2>/dev/null; apcaccess status 2>/dev/null | head ; } > "./${H}_SR-7.5_UPS-Service.txt" 2>&1
```

**Output:** `<HOST>_SR-7.5_Battery-Status.txt`
```bash
{ upower -d 2>/dev/null | grep -iE 'state|percentage|online|battery' | head; acpi -V 2>/dev/null | head ; } > "./${H}_SR-7.5_Battery-Status.txt" 2>&1
```

### SR/CR 7.6 - Network & security configuration settings

**Output:** `<HOST>_SR-CR-7.6_All-Sysctls.txt`
```bash
{ sysctl -a 2>/dev/null ; } > "./${H}_SR-CR-7.6_All-Sysctls.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.6_Loaded-Kernel-Modules.txt`
```bash
{ lsmod 2>/dev/null ; } > "./${H}_SR-CR-7.6_Loaded-Kernel-Modules.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.6_Service-Unit-Files.txt`
```bash
{ systemctl list-unit-files --type=service --no-pager 2>/dev/null ; } > "./${H}_SR-CR-7.6_Service-Unit-Files.txt" 2>&1
```

### SR/CR 7.7 - Least functionality

**Output:** `<HOST>_SR-CR-7.7_Enabled-Services.txt`
```bash
{ systemctl list-unit-files --state=enabled --no-pager 2>/dev/null ; } > "./${H}_SR-CR-7.7_Enabled-Services.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.7_Listening-Ports.txt`
```bash
{ ss -tulpnH 2>/dev/null | sort ; } > "./${H}_SR-CR-7.7_Listening-Ports.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.7_Installed-Packages-DEB.txt`
```bash
{ dpkg -l 2>/dev/null | awk '/^ii/{print $2"  "$3}' ; } > "./${H}_SR-CR-7.7_Installed-Packages-DEB.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.7_Installed-Packages-RPM.txt`
```bash
{ rpm -qa --qf '%{NAME}  %{VERSION}-%{RELEASE}\n' 2>/dev/null | sort ; } > "./${H}_SR-CR-7.7_Installed-Packages-RPM.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.7_Module-Blacklist.txt`
```bash
{ grep -rhE '^blacklist|^install' /etc/modprobe.d 2>/dev/null ; } > "./${H}_SR-CR-7.7_Module-Blacklist.txt" 2>&1
```

### SR/CR 7.8 - Component inventory

**Output:** `<HOST>_SR-CR-7.8_System-and-BIOS.txt`
```bash
{ hostnamectl 2>/dev/null; echo '==='; dmidecode -t system -t bios 2>/dev/null ; } > "./${H}_SR-CR-7.8_System-and-BIOS.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.8_Kernel-and-OS.txt`
```bash
{ uname -a; echo '==='; cat /etc/os-release 2>/dev/null ; } > "./${H}_SR-CR-7.8_Kernel-and-OS.txt" 2>&1
```

**Output:** `<HOST>_SR-CR-7.8_Network-Inventory.txt`
```bash
{ ip -br addr 2>/dev/null; ip -br link 2>/dev/null; lspci 2>/dev/null; lsusb 2>/dev/null ; } > "./${H}_SR-CR-7.8_Network-Inventory.txt" 2>&1
```
