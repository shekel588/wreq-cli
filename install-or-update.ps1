# install-or-update.ps1 - Install or update wreq via Scoop
# PowerShell: irm https://github.com/shekel588/wreq-cli/raw/main/install-or-update.ps1 | iex
& {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = "Stop"

    if (-not (Get-Command scoop -ErrorAction SilentlyContinue)) {
        throw "wreq: scoop is not installed. Use standalone installer: irm https://github.com/shekel588/wreq-cli/raw/main/install.ps1 | iex"
    }

    $hasBucket = @(scoop bucket list 2>$null | Where-Object { $_.Name -eq "shekel" }).Count -gt 0
    if (-not $hasBucket) {
        scoop bucket add shekel "https://github.com/shekel588/wreq-cli"
    }
    scoop update

    $installed = scoop info wreq 2>$null | Select-String "Installed"
    if ($installed) {
        scoop update wreq
    } else {
        scoop install wreq
    }

    wreq --version
}
