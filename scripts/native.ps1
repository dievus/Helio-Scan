# Windows PowerShell 5.1 turns native stderr into a terminating error when
# $ErrorActionPreference is Stop. Docker, curl, and openssl use stderr for
# normal progress and warnings, so run them with the caller's preference
# temporarily relaxed and let the caller check $LASTEXITCODE.
function Invoke-NativeCommand {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [string[]]$ArgumentList = @()
  )
  $previousPreference = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    & $FilePath @ArgumentList
  } finally {
    $ErrorActionPreference = $previousPreference
  }
}
