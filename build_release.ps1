param(
    [string[]]$Variants = @("esp32s3_generic", "esp32s3_r8", "esp32c3", "esp32")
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
    "P:\.espressif\idf\tools\riscv32-esp-elf\esp-14.2.0_20260121\riscv32-esp-elf\bin",
    "P:\.espressif\idf\tools\cmake\3.30.2\bin",
    "P:\.espressif\idf\tools\ninja\1.12.1",
    "P:\.espressif\idf\tools\ccache\4.12.1\ccache-4.12.1-windows-x86_64",
    "P:\.espressif\idf\tools\idf-exe\1.0.3",
    "C:\Users\ct\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\git\cmd"
)
$env:PATH = ($toolPaths -join ";") + ";" + $env:PATH

$py    = "P:\.espressif\idf\penvs\5.5.6\Scripts\python.exe"
$idfPy = Join-Path $env:IDF_PATH "tools\idf.py"
$outDir = Join-Path $PSScriptRoot "docs\firmware"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$map = @{
    "esp32s3_generic" = @{ chip = "esp32s3"; flash = "4MB"; boot_off = "0x0" }
    "esp32s3_r8"      = @{ chip = "esp32s3"; flash = "8MB"; boot_off = "0x0" }
    "esp32c3"         = @{ chip = "esp32c3"; flash = "4MB"; boot_off = "0x0" }
    "esp32"           = @{ chip = "esp32";   flash = "4MB"; boot_off = "0x1000" }
}

Push-Location $PSScriptRoot
try {
    foreach ($v in $Variants) {
        $info = $map[$v]
        $bdir = Join-Path $PSScriptRoot "build_$v"
        $cfg  = Join-Path $PSScriptRoot "configs\sdkconfig.$v"
        Write-Host "========================================="
        Write-Host "Building variant: $v (chip=$($info.chip))"
        Write-Host "========================================="

        & $py $idfPy -B $bdir "-DIDF_TARGET=$($info.chip)" "-DSDKCONFIG_DEFAULTS=$cfg" "-DSDKCONFIG=$bdir\sdkconfig" build
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "First attempt for $v exited $LASTEXITCODE, retrying once..."
            & $py $idfPy -B $bdir "-DIDF_TARGET=$($info.chip)" "-DSDKCONFIG_DEFAULTS=$cfg" "-DSDKCONFIG=$bdir\sdkconfig" build
            if ($LASTEXITCODE -ne 0) { throw "Build failed for $v" }
        }

        $otaBin    = Join-Path $outDir "fp2-miot-bridge-$v-ota.bin"
        $mergedBin = Join-Path $outDir "fp2-miot-bridge-$v-factory.bin"

        Copy-Item -Force (Join-Path $bdir "fp2_miot_bridge.bin") $otaBin

        & $py -m esptool --chip $info.chip merge_bin `
            -o $mergedBin `
            --flash_mode dio --flash_freq 40m --flash_size $info.flash `
            $info.boot_off (Join-Path $bdir "bootloader\bootloader.bin") `
            0x8000 (Join-Path $bdir "partition_table\partition-table.bin") `
            0x19000 (Join-Path $bdir "ota_data_initial.bin") `
            0x20000 (Join-Path $bdir "fp2_miot_bridge.bin")
        if ($LASTEXITCODE -ne 0) { throw "merge_bin failed for $v" }

        Write-Host "OK: $mergedBin ($([math]::Round((Get-Item $mergedBin).Length/1KB, 1)) KB)"
    }
} finally {
    Pop-Location
}
