# ASCII-only PowerShell 5.1 upgrade helper. Run inside extracted ProofFrame folder.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$pyCandidates = @()
$found = Get-Command python -ErrorAction SilentlyContinue
if ($found) { $pyCandidates += $found.Source }
$pyCandidates += "$env:LOCALAPPDATA\Python\pythoncore-3.15-64\python.exe"
$pyCandidates += "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe"
$pyCandidates += "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"
$py = $pyCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $py) {
    Write-Host 'Python was not found; open the README and use the absolute Python executable path.'
    exit 1
}
& $py -m pip install -r .\requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'Pillow installation failed' }
& $py -m unittest discover -s .\tests -v
if ($LASTEXITCODE -ne 0) { throw 'Local tests failed; not changing OpenCode configuration.' }
& $py .\install.py --upgrade
if ($LASTEXITCODE -ne 0) { throw 'Config update stopped; see README.' }
Write-Host 'ProofFrame updated. Restart OpenCode and run: opencode mcp list'
