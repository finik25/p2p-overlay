$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot '..\.venv\Scripts\python.exe'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    & $python -m pip install -r requirements.lock
    if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed' }
    & $python -m pip wheel --no-build-isolation --no-deps --wheel-dir results/wheels .
    if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
    & $python -m pip install --no-build-isolation -e ".[dev]"
    if ($LASTEXITCODE -ne 0) { throw 'Package installation failed' }
    & $python -m pip check
    if ($LASTEXITCODE -ne 0) { throw 'Dependency check failed' }
    & $python -m compileall -q src lab tests
    if ($LASTEXITCODE -ne 0) { throw 'Compilation failed' }
    & $python -m tabnanny src lab tests
    if ($LASTEXITCODE -ne 0) { throw 'Indentation check failed' }
    & $python -m ruff check src/ lab/ tests/
    if ($LASTEXITCODE -ne 0) { throw 'Ruff lint failed' }
    & $python -m ruff format --check src/ lab/ tests/
    if ($LASTEXITCODE -ne 0) { throw 'Ruff formatting failed' }
    & $python -m pytest --junitxml=results/i11-final-tests.xml
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed' }
} finally { Pop-Location }
