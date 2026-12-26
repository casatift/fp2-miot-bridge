param(
    [string]$Action = "build",
    [string]$Port = ""
)

$ErrorActionPreference = "Stop"

$env:IDF_PATH = "P:\.espressif\idf\frameworks\5.5.6"
$env:IDF_TOOLS_PATH = "P:\.espressif\idf"
$env:IDF_PYTHON_ENV_PATH = "P:\.espressif\idf\penvs\5.5.6"
$env:IDF_COMPONENT_MANAGER = "0"
$env:LOCALAPPDATA = "P:\.localappdata"
$env:ESP_ROM_ELF_DIR = "P:\.espressif\idf\tools\esp-rom-elfs\20260528"
$tmpDir = Join-Path $PSScriptRoot ".tmp"
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
$env:TEMP = $tmpDir
$env:TMP  = $tmpDir

$toolPaths = @(
    "P:\.espressif\idf\penvs\5.5.6\Scripts",
    "P:\.espressif\idf\tools\xtensa-esp-elf\esp-14.2.0_20260121\xtensa-esp-elf\bin",
    "P:\.espressif\idf\tools\cmake\3.30.2\bin",
    "P:\.espressif\idf\tools\ninja\1.12.1",
    "P:\.espressif\idf\tools\ccache\4.12.1\ccache-4.12.1-windows-x86_64",
    "P:\.espressif\idf\tools\idf-exe\1.0.3",
    "C:\Users\ct\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\git\cmd"
)
$env:PATH = ($toolPaths -join ";") + ";" + $env:PATH

$py = "P:\.espressif\idf\penvs\5.5.6\Scripts\python.exe"
$idfPy = Join-Path $env:IDF_PATH "tools\idf.py"

Push-Location $PSScriptRoot
try {
    if ($Action -eq "build") {
        & $py $idfPy build
    } elseif ($Action -eq "clean") {
        & $py $idfPy fullclean
    } elseif ($Action -eq "flash") {
        if (-not $Port) { throw "Please specify -Port COMx" }
        & $py $idfPy -p $Port flash monitor
    } else {
        & $py $idfPy $Action
    }
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
