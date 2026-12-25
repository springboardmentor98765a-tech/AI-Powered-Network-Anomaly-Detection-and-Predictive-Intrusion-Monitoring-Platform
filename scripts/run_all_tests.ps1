$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root '.venv\Scripts\python.exe'
if (!(Test-Path $python)) { throw 'Recovered virtual environment missing.' }
& $python (Join-Path $PSScriptRoot 'baseline_qa.py')
exit $LASTEXITCODE
