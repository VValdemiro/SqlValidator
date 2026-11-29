<#
.SYNOPSIS
    Builds, tests and packages the SQL Validator External Library for OutSystems Developer Cloud (ODC).

.DESCRIPTION
    1. dotnet clean
    2. dotnet test   (aborts WITHOUT creating the zip if any test fails)
    3. dotnet publish -c Release -r linux-x64 --self-contained false
    4. Packs only the required DLLs, flat at the root of SqlValidator.zip

    Upload the resulting SqlValidator.zip in ODC Portal > External Logic.
    Works on Windows PowerShell 5.1 and PowerShell 7+.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root        = $PSScriptRoot
$solution    = Join-Path $root 'SqlValidator.slnx'
$project     = Join-Path $root 'SqlValidator\SqlValidator.csproj'
$publishDir  = Join-Path $root 'artifacts\publish'
$zipPath     = Join-Path $root 'SqlValidator.zip'

function Invoke-Step {
    param(
        [Parameter(Mandatory)] [string] $Title,
        [Parameter(Mandatory)] [scriptblock] $Command
    )

    Write-Host ''
    Write-Host "==> $Title" -ForegroundColor Cyan
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "Step '$Title' failed with exit code $LASTEXITCODE."
    }
}

Push-Location $root
try {
    # Never leave a stale package behind: if anything below fails, no zip exists.
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    if (Test-Path $publishDir) { Remove-Item $publishDir -Recurse -Force }

    Invoke-Step 'dotnet clean' { dotnet clean $solution -c Release --nologo -v minimal }
    Invoke-Step 'dotnet clean (Debug)' { dotnet clean $solution -c Debug --nologo -v minimal }

    Write-Host ''
    Write-Host '==> dotnet test' -ForegroundColor Cyan
    dotnet test
    if ($LASTEXITCODE -ne 0) {
        Write-Host ''
        Write-Host "ERROR: unit tests failed (exit code $LASTEXITCODE). Package was NOT generated." -ForegroundColor Red
        exit 1
    }

    Invoke-Step 'dotnet publish (linux-x64, framework-dependent)' {
        dotnet publish $project -c Release -r linux-x64 --self-contained false -o $publishDir --nologo
    }

    # Only the assemblies the ODC runtime needs, flat at the zip root (no pdb/xml/json/sub-folders).
    $dlls = @(Get-ChildItem -Path $publishDir -Filter '*.dll' -File)
    $required = @(
        'SqlValidator.dll',
        'Microsoft.SqlServer.TransactSql.ScriptDom.dll',
        'OutSystems.ExternalLibraries.SDK.dll',
        'Microsoft.Extensions.Logging.Abstractions.dll'
    )
    foreach ($name in $required) {
        if (-not ($dlls | Where-Object Name -eq $name)) {
            throw "Required assembly '$name' was not found in '$publishDir'."
        }
    }

    Write-Host ''
    Write-Host '==> Creating SqlValidator.zip' -ForegroundColor Cyan
    Compress-Archive -Path ($dlls | ForEach-Object FullName) -DestinationPath $zipPath -CompressionLevel Optimal -Force

    $sizeKb = [math]::Round((Get-Item $zipPath).Length / 1KB, 1)
    Write-Host ''
    Write-Host "Package created: $zipPath ($sizeKb KB)" -ForegroundColor Green
    $dlls | ForEach-Object { Write-Host "  - $($_.Name)" }
}
catch {
    Write-Host ''
    Write-Host "ERROR: $($_.Exception.Message) Package was NOT generated." -ForegroundColor Red
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    exit 1
}
finally {
    Pop-Location
}
