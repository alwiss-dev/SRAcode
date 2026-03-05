param(
    [switch]$Setup,
    [switch]$NoAI,
    [switch]$LegacyTopology,
    [string]$ProjectPath = ".",
    [string]$Input = "schemas/examples/web_app_topology.json",
    [string]$Model = "llama3.2",
    # New subcommand switches
    [switch]$WhatIf,
    [switch]$Explain,
    [switch]$PolicyAudit,
    # New subcommand arguments
    [string]$Report = "",
    [string]$Scenario = "",
    [string]$Policy = "",
    [string]$Path = "",
    [string]$Language = "auto"
)

$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $projectRoot

if ([string]::IsNullOrWhiteSpace($Input)) {
    $Input = "schemas/examples/web_app_topology.json"
}

function Resolve-LinkerPath {
    $candidates = @(
        "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC",
        "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC",
        "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Tools\MSVC",
        "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Tools\MSVC",
        "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC",
        "C:\Program Files (x86)\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC",
        "C:\Program Files (x86)\Microsoft Visual Studio\2022\Professional\VC\Tools\MSVC",
        "C:\Program Files (x86)\Microsoft Visual Studio\2022\Enterprise\VC\Tools\MSVC"
    )

    foreach ($base in $candidates) {
        if (-not (Test-Path $base)) { continue }
        $toolset = Get-ChildItem $base -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending |
            Select-Object -First 1
        if (-not $toolset) { continue }

        $binPath = Join-Path $toolset.FullName "bin\Hostx64\x64"
        $linkExe = Join-Path $binPath "link.exe"
        if (Test-Path $linkExe) {
            return $binPath
        }
    }

    return $null
}

# Ensure Rust binaries are available in this shell.
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (Test-Path $cargoBin) {
    $env:Path = "$cargoBin;" + $env:Path
}

# Ensure Ollama binaries are available in this shell.
$ollamaDir = Join-Path $env:LOCALAPPDATA "Programs\Ollama"
$ollamaExe = Join-Path $ollamaDir "ollama.exe"
if (Test-Path $ollamaDir) {
    $env:Path = "$ollamaDir;" + $env:Path
}

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Host "[HATA] cargo bulunamadi. Rustup kurulu degil veya PATH sorunu var." -ForegroundColor Red
    exit 1
}

if (-not (Get-Command rustc -ErrorAction SilentlyContinue)) {
    Write-Host "[HATA] rustc bulunamadi." -ForegroundColor Red
    exit 1
}

# Rust MSVC toolchain needs linker from Build Tools.
if (-not (Get-Command link.exe -ErrorAction SilentlyContinue)) {
    $linkerBin = Resolve-LinkerPath
    if ($linkerBin) {
        $env:Path = "$linkerBin;" + $env:Path
    }
}

if (-not (Get-Command link.exe -ErrorAction SilentlyContinue)) {
    if ($Setup) {
        Write-Host "[INFO] Visual C++ Build Tools kuruluyor..." -ForegroundColor Yellow
        winget install --id Microsoft.VisualStudio.2022.BuildTools --exact --force --accept-package-agreements --accept-source-agreements --override "--quiet --wait --norestart --nocache --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"

        $linkerBin = Resolve-LinkerPath
        if ($linkerBin) {
            $env:Path = "$linkerBin;" + $env:Path
        }
    }

    if (-not (Get-Command link.exe -ErrorAction SilentlyContinue)) {
        Write-Host "[HATA] link.exe bulunamadi (Visual C++ Build Tools eksik)." -ForegroundColor Red
        Write-Host "Tek komut kurulum:" -ForegroundColor Yellow
        Write-Host "  .\run-sra.ps1 -Setup"
        Write-Host "Alternatif manuel komut:" -ForegroundColor Yellow
        Write-Host "  winget install --id Microsoft.VisualStudio.2022.BuildTools --exact --accept-package-agreements --accept-source-agreements --override \"--quiet --wait --norestart --nocache --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended\""
        exit 1
    }
}

if ($WhatIf) {
    if ([string]::IsNullOrWhiteSpace($Report)) {
        Write-Host "[HATA] -Report parametresi gerekli. Ornek: -Report report.json -Scenario 'API Gateway compromise'" -ForegroundColor Red
        exit 1
    }
    if ([string]::IsNullOrWhiteSpace($Scenario)) {
        Write-Host "[HATA] -Scenario parametresi gerekli." -ForegroundColor Red
        exit 1
    }
    & cargo run -p sra-cli -- what-if --report $Report --scenario $Scenario --model $Model --language $Language
    exit $LASTEXITCODE
}

if ($Explain) {
    if ([string]::IsNullOrWhiteSpace($Report)) {
        Write-Host "[HATA] -Report parametresi gerekli." -ForegroundColor Red
        exit 1
    }
    $explainArgs = @("explain", "--report", $Report, "--model", $Model, "--language", $Language)
    if (-not [string]::IsNullOrWhiteSpace($Path)) {
        $explainArgs += @("--path", $Path)
    }
    & cargo run -p sra-cli -- @explainArgs
    exit $LASTEXITCODE
}

if ($PolicyAudit) {
    if ([string]::IsNullOrWhiteSpace($Policy)) {
        Write-Host "[HATA] -Policy parametresi gerekli. Ornek: -Policy iam_policy.json" -ForegroundColor Red
        exit 1
    }
    & cargo run -p sra-cli -- policy-audit --policy $Policy --model $Model --language $Language
    exit $LASTEXITCODE
}

if ($LegacyTopology) {
    if (-not (Test-Path $Input)) {
        Write-Host "[HATA] Input dosyasi bulunamadi: $Input" -ForegroundColor Red
        exit 1
    }

    if ($NoAI) {
        & cargo run -p sra-cli -- analyze --input $Input
    } else {
        if (-not (Test-Path $ollamaExe)) {
            Write-Host "[HATA] Ollama bulunamadi." -ForegroundColor Red
            exit 1
        }
        & $ollamaExe list | Out-Null
        & cargo run -p sra-cli -- ai-analyze --input $Input --model $Model
    }
} else {
    if (-not (Test-Path $ProjectPath)) {
        Write-Host "[HATA] Project path bulunamadi: $ProjectPath" -ForegroundColor Red
        exit 1
    }

    if (-not $NoAI) {
        if (-not (Test-Path $ollamaExe)) {
            Write-Host "[HATA] Ollama bulunamadi." -ForegroundColor Red
            exit 1
        }
        & $ollamaExe list | Out-Null
        & cargo run -p sra-cli -- project-analyze --project-path $ProjectPath --model $Model
    } else {
        & cargo run -p sra-cli -- project-analyze --project-path $ProjectPath --model $Model --no-ai
    }
}
