# Tai WinDivert 2.2.2 (driver chinh chu, co chu ky so) vao cung thu muc voi VNBYEDPI.exe
# Neu Windows Defender xoa file: Windows Security > Virus & threat protection > Manage settings >
# Exclusions > Add an exclusion > Folder > chon thu muc chua VNBYEDPI.exe, roi chay lai script nay.
$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$zip = Join-Path $env:TEMP 'WinDivert-2.2.2-A.zip'
$tmp = Join-Path $env:TEMP 'WinDivert-2.2.2-A-x'
Write-Host 'Dang tai WinDivert 2.2.2...'
Invoke-WebRequest -UseBasicParsing 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip' -OutFile $zip
if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
Expand-Archive -Force $zip $tmp
Copy-Item (Join-Path $tmp 'WinDivert-2.2.2-A\x64\WinDivert.dll') $dir -Force
Copy-Item (Join-Path $tmp 'WinDivert-2.2.2-A\x64\WinDivert64.sys') $dir -Force
Remove-Item -Recurse -Force $tmp, $zip
Write-Host 'Xong! Da co WinDivert.dll va WinDivert64.sys. Gio chay VNBYEDPI.exe.' -ForegroundColor Green
pause
