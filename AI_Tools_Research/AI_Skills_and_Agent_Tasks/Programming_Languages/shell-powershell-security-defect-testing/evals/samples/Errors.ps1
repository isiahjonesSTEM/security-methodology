# Sample with planted defects, one label for each. It is read by the tests and is never run.
$server = 'hist1'
try {
    Copy-Item C:\Data\a.csv D:\Keep                           # EXPECT SH-PSE-01
    Get-Content D:\Keep\a.csv
} catch {
    Write-Warning 'no copy'
    exit 0                                                    # EXPECT SH-PSE-06
}
try {
    Restart-Service PumpAgent -ErrorAction Stop
} catch { }                                                   # EXPECT SH-PSE-02
Start-Service PumpAgent -ErrorAction SilentlyContinue         # EXPECT SH-PSE-03
Start-Process C:\Tools\load.exe
if ($LASTEXITCODE -ne 0) { 'bad' }                            # EXPECT SH-PSE-05
try {
    [IO.File]::ReadAllText('C:\Data\a.csv')
} catch [Exception] {
    throw
} catch [IO.IOException] {                                    # EXPECT SH-PSE-07
    throw
}
try {
    $link = New-Object System.Data.SqlClient.SqlConnection "Server=$server;Integrated Security=true"   # EXPECT SH-PSE-09
    $link.Open()
    $link.Close()
} catch { throw }
while (-not (Test-Path C:\Data\ready.txt)) {                  # EXPECT SH-PSE-10
    Start-Sleep 5
}
$job = Start-Job { 5 }
Wait-Job $job                                                 # EXPECT SH-PSE-11
'one'
'two'
'three'
'four'
'five'
$ErrorActionPreference = 'Continue'                           # EXPECT SH-PSE-08
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
Get-Date
