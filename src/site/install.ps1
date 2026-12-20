# Installs Codebridge for the current user. No admin rights needed.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $name = 'codebridge-windows-x86_64.exe'
    $from = if ($env:CODEBRIDGE_DOWNLOAD) { $env:CODEBRIDGE_DOWNLOAD } else { 'https://github.com/xxparthparekhxx/codebridge/releases/latest/download' }
    $dir = Join-Path $env:LOCALAPPDATA 'Programs\codebridge'
    $new = Join-Path $dir 'codebridge.new'
    New-Item -ItemType Directory -Force $dir | Out-Null

    Write-Host "Downloading $name"
    Invoke-WebRequest -UseBasicParsing "$from/$name" -OutFile $new
    $sums = Join-Path $dir 'SHA256SUMS'
    Invoke-WebRequest -UseBasicParsing "$from/SHA256SUMS" -OutFile $sums
    $want = (Get-Content $sums | Where-Object { $_ -match ([regex]::Escape($name) + '$') }) -replace '\s.*', ''
    Remove-Item $sums
    if (-not $want -or (Get-FileHash $new -Algorithm SHA256).Hash -ne $want) { Remove-Item $new; throw 'The download was damaged. Try again.' }
    Move-Item -Force $new (Join-Path $dir 'codebridge.exe')

    $path = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($path -split ';') -notcontains $dir) { [Environment]::SetEnvironmentVariable('Path', ($path.TrimEnd(';') + ';' + $dir).TrimStart(';'), 'User') }
    if (($env:Path -split ';') -notcontains $dir) { $env:Path += ";$dir" }
    Write-Host "Installed $(& (Join-Path $dir 'codebridge.exe') version) in $dir"
    Write-Host ''
    Write-Host 'Next: @LOGIN@'
}
