[CmdletBinding()]
param(
    [string]$RootPath = (Join-Path $PSScriptRoot '..')
)

$ErrorActionPreference = 'Stop'
$failures = [System.Collections.Generic.List[string]]::new()

function Add-Failure {
    param([string]$Message)
    $failures.Add($Message)
    Write-Host "::error::$Message"
}

$root = (Resolve-Path $RootPath).Path

Get-ChildItem -Path $root -Recurse -File -Include '*.json' |
    Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' } |
    ForEach-Object {
        try {
            $content = Get-Content -Raw -LiteralPath $_.FullName
            if ([string]::IsNullOrWhiteSpace($content)) {
                throw 'file is empty'
            }

            $null = $content | ConvertFrom-Json -Depth 100
        }
        catch {
            Add-Failure "$($_.FullName): invalid JSON ($($_.Exception.Message))"
        }
    }

Get-ChildItem -Path $root -Recurse -File -Include '*.ps1','*.psm1' |
    Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' } |
    ForEach-Object {
        $tokens = $null
        $parseErrors = $null
        [System.Management.Automation.Language.Parser]::ParseFile(
            $_.FullName,
            [ref]$tokens,
            [ref]$parseErrors
        ) | Out-Null

        if ($parseErrors.Count -gt 0) {
            $messages = $parseErrors | ForEach-Object { $_.Message }
            Add-Failure "$($_.FullName): PowerShell syntax errors: $($messages -join '; ')"
        }
    }

$bicepFiles = Get-ChildItem -Path (Join-Path $root 'MicrosoftSentinel') -Recurse -File -Filter '*.bicep' -ErrorAction SilentlyContinue
if ($bicepFiles.Count -gt 0 -and -not (Get-Command az -ErrorAction SilentlyContinue)) {
    Write-Warning 'Azure CLI is not installed; skipping Bicep compilation.'
}
elseif ($bicepFiles.Count -gt 0) {
    foreach ($file in $bicepFiles) {
        az bicep build --file $file.FullName --stdout *> $null
        if ($LASTEXITCODE -ne 0) {
            Add-Failure "$($file.FullName): Bicep compilation failed"
        }
    }
}

if ($failures.Count -gt 0) {
    throw "Sentinel asset validation failed with $($failures.Count) error(s)."
}

Write-Host "Sentinel asset validation passed."