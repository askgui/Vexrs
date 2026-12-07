<#
.SYNOPSIS
Publicação ordenada dos pacotes npm do Vexrs no Windows PowerShell.

.DESCRIPTION
Por padrão publica de verdade no npm (se $env:NPM_TOKEN não estiver definido e
não houver sessão ativa em `npm whoami`, solicita colar o token no terminal).
Use -DryRun para apenas simular sem publicar.
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$Execute,
    [string]$From = "",
    [string]$Otp = ""
)

$ErrorActionPreference = "Stop"

if ($DryRun -and $Execute) {
    Write-Error "Use apenas -DryRun ou -Execute, não ambos."
    exit 2
}

$Mode = if ($DryRun) { "dry-run" } else { "execute" }
$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RootDir

function Invoke-QuietExit {
    param([scriptblock]$Block)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = (& $Block 2>&1 | Out-String)
        return [PSCustomObject]@{
            ExitCode = $LASTEXITCODE
            Output   = $out
        }
    } finally {
        $ErrorActionPreference = $prev
    }
}

$PkgDirs = [System.Collections.Generic.List[string]]::new()
$PkgDirs.Add("packages/client")
$PkgDirs.Add("packages/react")
if (Test-Path "packages/vexrs/package.json") {
    $PkgDirs.Add("packages/vexrs")
}

$Packages = foreach ($dir in $PkgDirs) {
    $pkg = Get-Content -Raw (Join-Path $RootDir "$dir/package.json") | ConvertFrom-Json
    [PSCustomObject]@{
        Dir     = $dir
        Name    = [string]$pkg.name
        Version = [string]$pkg.version
    }
}

if ($From -and -not ($Packages.Name -contains $From)) {
    Write-Error "Pacote desconhecido em -From: $From"
    exit 2
}

$Published = [System.Collections.Generic.List[string]]::new()
$Skipped   = [System.Collections.Generic.List[string]]::new()
$Pending   = [System.Collections.Generic.List[string]]::new()
foreach ($p in $Packages) { $Pending.Add($p.Name) }

function Show-Summary {
    Write-Host ""
    Write-Host "=== Resumo ($Mode) ==="
    Write-Host ("Publicados ({0}): {1}" -f $Published.Count, $(if ($Published.Count) { $Published -join " " } else { "nenhum" }))
    Write-Host ("Pulados    ({0}): {1}" -f $Skipped.Count, $(if ($Skipped.Count) { $Skipped -join " " } else { "nenhum" }))
    Write-Host ("Pendentes  ({0}): {1}" -f $Pending.Count, $(if ($Pending.Count) { $Pending -join " " } else { "nenhum" }))
}

$TmpNpmrc = $null
$PrevUserCfgUpper = $env:NPM_CONFIG_USERCONFIG
$PrevUserCfgLower = $env:npm_config_userconfig

try {
    if ($Mode -eq "execute") {
        $token = $env:NPM_TOKEN
        if ([string]::IsNullOrWhiteSpace($token)) {
            $who = Invoke-QuietExit { npm whoami }
            if ($who.ExitCode -ne 0) {
                $sec = Read-Host "Cole o NPM_TOKEN (entrada oculta)" -AsSecureString
                $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
                try {
                    $token = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
                } finally {
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                }
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($token)) {
            $TmpNpmrc = [System.IO.Path]::GetTempFileName()
            [System.IO.File]::WriteAllText(
                $TmpNpmrc,
                "//registry.npmjs.org/:_authToken=$($token.Trim())`n",
                [System.Text.UTF8Encoding]::new($false)
            )
            $env:NPM_CONFIG_USERCONFIG = $TmpNpmrc
            $env:npm_config_userconfig = $TmpNpmrc
        } else {
            $who = Invoke-QuietExit { npm whoami }
            if ($who.ExitCode -ne 0) {
                Write-Error "NPM_TOKEN não informado e nenhuma sessão ativa do npm (npm whoami falhou)."
                exit 1
            }
        }
    }

    $started = [string]::IsNullOrEmpty($From)
    foreach ($p in $Packages) {
        if (-not $started) {
            if ($p.Name -eq $From) {
                $started = $true
            } else {
                $Skipped.Add($p.Name)
                $null = $Pending.Remove($p.Name)
                continue
            }
        }

        Write-Host "==> Processando $($p.Name)@$($p.Version) ($($p.Dir))..."

        if ($Mode -eq "dry-run") {
            $sim = Invoke-QuietExit { pnpm publish $p.Dir --dry-run --access public --no-git-checks }
            Write-Host $sim.Output
            if ($sim.ExitCode -ne 0) {
                Show-Summary
                exit $sim.ExitCode
            }
            $Published.Add("$($p.Name) (simulado)")
            $null = $Pending.Remove($p.Name)
            continue
        }

        $viewRes = Invoke-QuietExit { npm view "$($p.Name)@$($p.Version)" version }
        if ($viewRes.ExitCode -eq 0 -and $viewRes.Output.Trim() -eq $p.Version) {
            Write-Host "    [skip] $($p.Name)@$($p.Version) já publicado no npm."
            $Skipped.Add($p.Name)
            $null = $Pending.Remove($p.Name)
            continue
        }

        $pubRes = Invoke-QuietExit {
            if ([string]::IsNullOrWhiteSpace($Otp)) {
                pnpm publish $p.Dir --access public --no-git-checks
            } else {
                pnpm publish $p.Dir --access public --no-git-checks --otp $Otp
            }
        }
        if ($pubRes.ExitCode -ne 0 -and ($pubRes.Output -match "EOTP|Two-factor authentication|one-time password")) {
            $promptOtp = (Read-Host "2FA exigido pelo npm. Digite o código OTP do autenticador (ou Enter para cancelar)").Trim()
            if (-not [string]::IsNullOrWhiteSpace($promptOtp)) {
                $pubRes = Invoke-QuietExit {
                    pnpm publish $p.Dir --access public --no-git-checks --otp $promptOtp
                }
            }
        }
        if ($pubRes.ExitCode -eq 0) {
            Write-Host $pubRes.Output
            $Published.Add($p.Name)
            $null = $Pending.Remove($p.Name)
        } elseif ($pubRes.Output -match "EPUBLISHCONFLICT|cannot publish over the previously published versions|already exists") {
            Write-Host "    [skip] $($p.Name)@$($p.Version) já publicado no npm."
            $Skipped.Add($p.Name)
            $null = $Pending.Remove($p.Name)
        } else {
            [Console]::Error.WriteLine($pubRes.Output)
            [Console]::Error.WriteLine("ERRO: falha ao publicar $($p.Name)@$($p.Version).")
            [Console]::Error.WriteLine("Retome com: .\scripts\publish-npm.ps1 -From $($p.Name)")
            Show-Summary
            exit $pubRes.ExitCode
        }
    }

    Show-Summary
} finally {
    if ($TmpNpmrc -and (Test-Path $TmpNpmrc)) {
        Remove-Item -Force $TmpNpmrc -ErrorAction SilentlyContinue
    }
    $env:NPM_CONFIG_USERCONFIG = $PrevUserCfgUpper
    $env:npm_config_userconfig = $PrevUserCfgLower
}
