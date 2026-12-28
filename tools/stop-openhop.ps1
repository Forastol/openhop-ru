# Останавливает процессы openhop, запущенные из папки установки (вызывается деинсталлятором).
# Работает и в 32-битном PowerShell (Inno Setup запускает его из SysWOW64): там Get-Process.Path
# у 64-битных процессов пустой, поэтому основной путь — через Win32_Process (CIM).
param([Parameter(Mandatory = $true)][string]$AppDir)

$root = [System.IO.Path]::GetFullPath($AppDir).TrimEnd('\') + '\'
$targets = New-Object System.Collections.Generic.List[int]

try {
    Get-CimInstance -ClassName Win32_Process -Filter "Name = 'openhop.exe'" -ErrorAction Stop | ForEach-Object {
        $exe = $_.ExecutablePath
        if ($exe) {
            try {
                $full = [System.IO.Path]::GetFullPath($exe)
                if ($full.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $targets.Add([int]$_.ProcessId)
                }
            } catch { }
        }
    }
} catch { }

if ($targets.Count -eq 0) {
    Get-Process -Name openhop -ErrorAction SilentlyContinue | ForEach-Object {
        $path = $null
        try { $path = $_.Path } catch { }
        if ($path -and $path.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
            $targets.Add([int]$_.Id)
        }
    }
}

foreach ($procId in $targets) {
    try {
        Stop-Process -Id $procId -Force -ErrorAction Stop
    } catch {
        try { & taskkill.exe /F /PID $procId 2>$null | Out-Null } catch { }
    }
}

# Ждём фактического завершения, чтобы установщик успел удалить файлы
$deadline = (Get-Date).AddSeconds(5)
while ((Get-Date) -lt $deadline) {
    $alive = $false
    foreach ($procId in $targets) {
        if (Get-Process -Id $procId -ErrorAction SilentlyContinue) { $alive = $true; break }
    }
    if (-not $alive) { break }
    Start-Sleep -Milliseconds 150
}

exit 0
