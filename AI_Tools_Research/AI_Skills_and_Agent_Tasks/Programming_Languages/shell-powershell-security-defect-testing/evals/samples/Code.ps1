# Sample with planted defects, one label for each. It is read by the tests and is never run.
$typed = Read-Host 'What'
$level = 5
Invoke-Expression "Get-Service $typed"                        # EXPECT SH-PSC-01
Invoke-Expression '$level + 1'                                # EXPECT SH-PSC-02
$block = [scriptblock]::Create("Get-Process $typed")          # EXPECT SH-PSC-03
& $block
cmd /c "ping $typed"                                          # EXPECT SH-PSC-04
Invoke-Sqlcmd -Query "select * from tag where name = '$typed'"   # EXPECT SH-PSC-05
Invoke-Expression (New-Object Net.WebClient).DownloadString('https://tools.example/x.ps1')   # EXPECT SH-PSC-06
$state = Import-Clixml '\\share\public\state.xml'             # EXPECT SH-PSC-07
Get-ADUser -Filter "Name -like '$typed'"                      # EXPECT SH-PSC-08
foreach ($file in Get-ChildItem C:\Reports) {
    Remove-Item $file.FullName                                # EXPECT SH-PSC-09
}
powershell -EncodedCommand RwBlAHQALQBEAGEAdABlAA==           # EXPECT SH-PSC-10
"$state $level"
