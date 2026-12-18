# Сборка программы участника в .exe (Windows 10/11, Python 3.11+).
# Запуск из корня проекта:
#   powershell -ExecutionPolicy Bypass -File packaging\build_exe.ps1 -Config путь\к\keycollect_config.json
# Результат: dist\keycollect-<версия>-win64.zip (каталог keycollect с keycollect.exe и
# keycollect_config.json рядом). Сборка выполняется только на Windows: PyInstaller не
# собирает .exe из Linux.
param(
    [Parameter(Mandatory = $true)][string]$Config,
    [string]$Python = "py -3.12"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# Конфигурация участника должна содержать открытый ключ экспериментатора.
$cfg = Get-Content $Config -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $cfg.lab_public_key -or $cfg.lab_public_key -like "ВСТАВЬТЕ*") {
    throw "В $Config не задан lab_public_key (выполните python -m keycollect.lab --lab-dir ... init)"
}

Invoke-Expression "$Python -m venv .venv-build"
& .\.venv-build\Scripts\python.exe -m pip install --upgrade pip
& .\.venv-build\Scripts\python.exe -m pip install . "pyinstaller>=6"
& .\.venv-build\Scripts\pyinstaller.exe --noconfirm --clean packaging\keycollect.spec

Copy-Item $Config dist\keycollect\keycollect_config.json -Force
& .\.venv-build\Scripts\python.exe -m keycollect --config dist\keycollect\keycollect_config.json --help | Out-Null

$version = (& .\.venv-build\Scripts\python.exe -c "import keycollect; print(keycollect.__version__)").Trim()
$zip = "dist\keycollect-$version-win64.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path dist\keycollect -DestinationPath $zip
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash
Write-Host "Готово: $zip"
Write-Host "SHA-256: $hash  (сообщите участникам для проверки целостности архива)"
