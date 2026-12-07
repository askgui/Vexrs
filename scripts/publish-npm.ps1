<#
.SYNOPSIS
Publicação ordenada dos pacotes npm do Vexrs no Windows PowerShell.

.DESCRIPTION
Modo padrão: -DryRun (simulado). Use -Execute para publicar de verdade.
Se $env:NPM_TOKEN não estiver definido e não houver sessão em `npm whoami`,
o script solicita que você cole o token no terminal (entrada oculta).
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$Execute,
    [string]$From = ""
)

$ErrorActionPreference = "Stop"

if ($DryRun -and $Execute) {
    Write-Error "Use apenas -DryRun ou -Execute, não ambos."
    exit 2
}

$Mode = if ($Execute) { "execute" } else { "dry-run" }
$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RootDir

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
            $null = npm whoami 2>$null
            if ($LASTEXITCODE -ne 0) {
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
            $null = npm whoami 2>$null
            if ($LASTEXITCODE -ne 0) {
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
            & pnpm publish $p.Dir --dry-run --access public --no-git-checks
            if ($LASTEXITCODE -ne 0) {
                Show-Summary
                exit $LASTEXITCODE
            }
            $Published.Add("$($p.Name) (simulado)")
            $null = $Pending.Remove($p.Name)
            continue
        }

        $existing = (npm view "$($p.Name)@$($p.Version)" version 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -eq 0 -and $existing -eq $p.Version) {
            Write-Host "    [skip] $($p.Name)@$($p.Version) já publicado no npm."
            $Skipped.Add($p.Name)
            $null = $Pending.Remove($p.Name)
            continue
        }

        $pubOut = (& pnpm publish $p.Dir --access public --no-git-checks 2>&1 | Out-String)
        $pubExit = $LASTEXITCODE
        if ($pubExit -eq 0) {
            Write-Host $pubOut
            $Published.Add($p.Name)
            $null = $Pending.Remove($p.Name)
        } elseif ($pubOut -match "EPUBLISHCONFLICT|cannot publish over the previously published versions|already exists") {
            Write-Host "    [skip] $($p.Name)@$($p.Version) já publicado no npm."
            $Skipped.Add($p.Name)
            $null = $Pending.Remove($p.Name)
        } else {
            [Console]::Error.WriteLine($pubOut)
            [Console]::Error.WriteLine("ERRO: falha ao publicar $($p.Name)@$($p.Version).")
            [Console]::Error.WriteLine("Retome com: .\scripts\publish-npm.ps1 -Execute -From $($p.Name)")
            Show-Summary
            exit $pubExit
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
