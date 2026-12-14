<#
.SYNOPSIS
Publicação ordenada das crates Vexrs no crates.io via Windows PowerShell.

.DESCRIPTION
Modo padrão: -DryRun (simula e valida sem publicar). Use -Execute para publicar de verdade
no crates.io (usa $env:CARGO_REGISTRY_TOKEN ou solicita colar o token de forma oculta).
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$Execute,
    [switch]$AllowDirty,
    [string]$From = ""
)

$ErrorActionPreference = "Stop"

if ($DryRun -and $Execute) {
    Write-Error "Use apenas -DryRun ou -Execute, não ambos."
    exit 2
}

$Mode = if ($Execute) { "execute" } else { "dry-run" }
$MaxRetries = 5
$DefaultRateLimitWait = 60

$Crates = @(
    "vexrs-core",
    "vexrs-policy",
    "vexrs-errors-derive",
    "vexrs-errors",
    "vexrs-build",
    "vexrs-store",
    "vexrs-outbox",
    "vexrs-server",
    "vexrs-testing",
    "vexrs-store-postgres",
    "vexrs-store-redis",
    "vexrs-cedar",
    "vexrs-loadtest",
    "vexrs-cli",
    "vexrs"
)

if ($From -and -not ($Crates -contains $From)) {
    Write-Error "Crate desconhecido em -From: $From"
    exit 2
}

$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RootDir

function Invoke-CargoCapture {
    param([string[]]$CargoArgs)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $lines = (& cargo @CargoArgs 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.ToString() } else { "$_" }
        })
        return [PSCustomObject]@{
            ExitCode = $LASTEXITCODE
            Output   = ($lines -join [Environment]::NewLine)
        }
    } finally {
        $ErrorActionPreference = $prev
    }
}

$DirtyArgs = if ($AllowDirty) { @("--allow-dirty") } else { @() }

$metaRes = Invoke-CargoCapture -CargoArgs @("metadata", "--no-deps", "--format-version=1", "--locked")
if ($metaRes.ExitCode -ne 0) {
    [Console]::Error.WriteLine($metaRes.Output)
    exit $metaRes.ExitCode
}
$meta = $metaRes.Output | ConvertFrom-Json
$CrateVersions = @{}
foreach ($pkg in $meta.packages) {
    $CrateVersions[[string]$pkg.name] = [string]$pkg.version
}

$uniqueVersions = @($Crates | ForEach-Object { $CrateVersions[$_] } | Sort-Object -Unique)
if ($uniqueVersions.Count -ne 1 -or [string]::IsNullOrWhiteSpace($uniqueVersions[0])) {
    Write-Error ("Versões desalinhadas entre as crates publicáveis: " + (($Crates | ForEach-Object { "$_=$($CrateVersions[$_])" }) -join ", "))
    exit 1
}
Write-Host ("Versão alinhada em todas as {0} crates: v{1}" -f $Crates.Count, $uniqueVersions[0])

function Test-AlreadyPublished {
    param([string]$Crate, [string]$Version)
    try {
        $resp = Invoke-WebRequest -Uri "https://crates.io/api/v1/crates/$Crate/$Version" -Method Get -Headers @{ "User-Agent" = "vexrs-publish-script" } -UseBasicParsing -ErrorAction Stop
        return ($resp.StatusCode -eq 200)
    } catch {
        return $false
    }
}

function Get-RateLimitWaitSeconds {
    param([string]$Text)
    if ($Text -match "(?i)retry-after:?\s*(\d+)") {
        $s = [int]$Matches[1]
        if ($s -gt 0) { return $s }
    }
    if ($Text -match "(?i)(wait|try\s+again\s+(in|after))\s+(\d+)\s*(s|sec|seconds?)") {
        $s = [int]$Matches[3]
        if ($s -gt 0) { return $s }
    }
    return $DefaultRateLimitWait
}

$Published = [System.Collections.Generic.List[string]]::new()
$Skipped   = [System.Collections.Generic.List[string]]::new()
$Pending   = [System.Collections.Generic.List[string]]::new()
foreach ($c in $Crates) { $Pending.Add($c) }

function Show-Summary {
    Write-Host ""
    Write-Host "=== Resumo ($Mode) ==="
    Write-Host ("Publicados ({0}): {1}" -f $Published.Count, $(if ($Published.Count) { $Published -join " " } else { "nenhum" }))
    Write-Host ("Pulados    ({0}): {1}" -f $Skipped.Count, $(if ($Skipped.Count) { $Skipped -join " " } else { "nenhum" }))
    Write-Host ("Pendentes  ({0}): {1}" -f $Pending.Count, $(if ($Pending.Count) { $Pending -join " " } else { "nenhum" }))
}

if ($Mode -eq "dry-run") {
    Write-Host "[dry-run] Validando lista de arquivos de todas as crates (--locked)..."
    $started = [string]::IsNullOrEmpty($From)
    foreach ($crate in $Crates) {
        if (-not $started) {
            if ($crate -eq $From) {
                $started = $true
            } else {
                $Skipped.Add($crate)
                $null = $Pending.Remove($crate)
                continue
            }
        }
        Write-Host "[dry-run] cargo package --list -p $crate --locked"
        $listRes = Invoke-CargoCapture -CargoArgs (@("package", "--list", "-p", $crate, "--locked") + $DirtyArgs)
        if ($listRes.ExitCode -ne 0) {
            [Console]::Error.WriteLine($listRes.Output)
            Show-Summary
            exit $listRes.ExitCode
        }
    }

    Write-Host "[dry-run] Validando árvore de publicação com cargo publish --workspace --dry-run --locked..."
    $dryRes = Invoke-CargoCapture -CargoArgs (@("publish", "--workspace", "--dry-run", "--locked") + $DirtyArgs)
    if ($dryRes.ExitCode -eq 0) {
        Write-Host $dryRes.Output
        foreach ($crate in $Crates) {
            if ($Pending.Contains($crate)) {
                $null = $Pending.Remove($crate)
                $Published.Add("$crate (simulado)")
            }
        }
    } elseif ($dryRes.Output -match "(?i)failed to update registry|SEC_E_UNTRUSTED_ROOT|Could not resolve|SSL|curl failed") {
        [Console]::Error.WriteLine("[dry-run] AVISO: índice do crates.io inacessível; validando crates-folha offline com cargo package...")
        foreach ($leaf in @("vexrs-core", "vexrs-policy", "vexrs-errors-derive")) {
            Write-Host "[dry-run] cargo package -p $leaf --locked --offline"
            $leafRes = Invoke-CargoCapture -CargoArgs (@("package", "-p", $leaf, "--locked", "--offline") + $DirtyArgs)
            if ($leafRes.ExitCode -ne 0) {
                [Console]::Error.WriteLine($leafRes.Output)
                Show-Summary
                exit $leafRes.ExitCode
            }
        }
        Write-Host ("[dry-run] Ordem planejada para -Execute: " + ($Crates -join " "))
    } else {
        [Console]::Error.WriteLine($dryRes.Output)
        Show-Summary
        exit $dryRes.ExitCode
    }

    Show-Summary
    exit 0
}

$PrevToken = $env:CARGO_REGISTRY_TOKEN
try {
    if ([string]::IsNullOrWhiteSpace($env:CARGO_REGISTRY_TOKEN)) {
        $sec = Read-Host "Cole o CARGO_REGISTRY_TOKEN (entrada oculta)" -AsSecureString
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
        try {
            $token = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        } finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
        if ([string]::IsNullOrWhiteSpace($token)) {
            Write-Error "CARGO_REGISTRY_TOKEN não informado."
            exit 1
        }
        $env:CARGO_REGISTRY_TOKEN = $token.Trim()
    }

    $started = [string]::IsNullOrEmpty($From)
    foreach ($crate in $Crates) {
        if (-not $started) {
            if ($crate -eq $From) {
                $started = $true
            } else {
                $Skipped.Add($crate)
                $null = $Pending.Remove($crate)
                continue
            }
        }

        $version = $CrateVersions[$crate]
        Write-Host "==> Processando $crate v$version..."

        if (Test-AlreadyPublished -Crate $crate -Version $version) {
            Write-Host "    [skip] $crate v$version já existe no crates.io."
            $Skipped.Add($crate)
            $null = $Pending.Remove($crate)
            continue
        }

        $attempt = 1
        while ($true) {
            $pubRes = Invoke-CargoCapture -CargoArgs (@("publish", "-p", $crate, "--locked") + $DirtyArgs)
            if ($pubRes.ExitCode -eq 0) {
                Write-Host $pubRes.Output
                $Published.Add($crate)
                $null = $Pending.Remove($crate)
                Start-Sleep -Seconds 2
                break
            }

            if ($pubRes.Output -match "(?i)already exists|is already uploaded") {
                Write-Host "    [skip] $crate v$version já publicado (crates.io)."
                $Skipped.Add($crate)
                $null = $Pending.Remove($crate)
                break
            }

            if ($pubRes.Output -match "(?i)429|Too Many Requests|rate.?limit") {
                if ($attempt -ge $MaxRetries) {
                    [Console]::Error.WriteLine($pubRes.Output)
                    [Console]::Error.WriteLine("ERRO: limite de taxa (HTTP 429) persistente ao publicar $crate.")
                    [Console]::Error.WriteLine("Retome com: .\scripts\publish-crates.ps1 -Execute -From $crate")
                    Show-Summary
                    exit 1
                }
                $waitSecs = Get-RateLimitWaitSeconds -Text $pubRes.Output
                Write-Host "    [rate-limit] HTTP 429 em $crate; aguardando ${waitSecs}s (tentativa $attempt/$MaxRetries)..."
                Start-Sleep -Seconds $waitSecs
                $attempt++
                continue
            }

            [Console]::Error.WriteLine($pubRes.Output)
            [Console]::Error.WriteLine("ERRO: falha ao publicar $crate.")
            [Console]::Error.WriteLine("Retome com: .\scripts\publish-crates.ps1 -Execute -From $crate")
            Show-Summary
            exit $pubRes.ExitCode
        }
    }

    Show-Summary
} finally {
    $env:CARGO_REGISTRY_TOKEN = $PrevToken
}
