[CmdletBinding()]
param(
    [ValidateSet('all', 'gui', 'cli', 'tests', 'test', 'clean')]
    [string]$Target = 'all',
    [ValidateRange(1, 64)]
    [int]$Jobs = 2
)

$ErrorActionPreference = 'Stop'
$make = Get-Command mingw32-make.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $make) {
    $make = Get-Command make.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
}
if (-not $make) {
    throw 'GNU Make not found. Add the MinGW-w64 bin directory containing mingw32-make.exe to PATH.'
}
if ($Target -ne 'clean') {
    foreach ($tool in @('g++.exe', 'windres.exe')) {
        if (-not (Get-Command $tool -CommandType Application -ErrorAction SilentlyContinue)) {
            throw "$tool not found. Check the MinGW-w64 PATH."
        }
    }
}

Push-Location -LiteralPath $PSScriptRoot
try {
    & $make.Source "-j$Jobs" $Target
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $code
