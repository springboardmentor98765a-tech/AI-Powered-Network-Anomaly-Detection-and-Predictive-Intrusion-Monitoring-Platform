$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { throw 'Recovered virtual environment missing' }
& $python (Join-Path $PSScriptRoot 'postgres_qa.py')
exit $LASTEXITCODE
