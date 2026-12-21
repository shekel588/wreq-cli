# install.ps1 - Installer and updater for wreq on Windows x86_64
# PowerShell: irm https://github.com/shekel588/wreq-cli/raw/main/install.ps1 | iex
# Universal : powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://github.com/shekel588/wreq-cli/raw/main/install.ps1 | iex"
& {
    param(
        [string]$Version = $(if ($env:WREQ_VERSION) { $env:WREQ_VERSION } else { "latest" }),
        [string]$InstallDir = $(if ($env:WREQ_INSTALL_DIR) { $env:WREQ_INSTALL_DIR } else { "" })
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = "Stop"
    $ProgressPreference = "SilentlyContinue"

    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw "wreq: install.ps1 is for Windows only (on Linux, use install.sh)"
    }
    if (-not [Environment]::Is64BitOperatingSystem) {
        throw "wreq: unsupported OS architecture (need 64-bit Windows)"
    }

    if ([string]::IsNullOrWhiteSpace($Version)) {
        $Version = "latest"
    }
    $Version = $Version.Trim()

    if ([string]::IsNullOrWhiteSpace($InstallDir)) {
        if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            throw "wreq: LOCALAPPDATA is not set; set WREQ_INSTALL_DIR or pass -InstallDir"
        }
        $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\wreq"
    }
    $InstallDir = [System.IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($InstallDir.Trim()))
    if ($InstallDir.Length -gt 3) {
        $InstallDir = $InstallDir.TrimEnd('\', '/')
    }

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {
        # Modern .NET runtimes negotiate TLS 1.2/1.3 automatically.
    }

    $repo = "shekel588/wreq-cli"
    $asset = "wreq-windows-x64.zip"
    if ($Version -eq "latest") {
        $baseUrl = "https://github.com/$repo/releases/latest/download"
    } else {
        $tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
        $baseUrl = "https://github.com/$repo/releases/download/$tag"
    }

    $zipUrl = "$baseUrl/$asset"
    $shaUrl = "$baseUrl/$asset.sha256"

    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wreq-install-" + [Guid]::NewGuid().ToString("N"))
    $exePath = Join-Path $InstallDir "wreq.exe"
    $stageExeInstall = Join-Path $InstallDir ("wreq.exe.tmp." + $PID)

    try {
        New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
        $tempZip = Join-Path $tempDir $asset
        $tempSha = Join-Path $tempDir "$asset.sha256"
        $stageDir = Join-Path $tempDir "stage"

        Write-Host "Downloading wreq ($Version) from $baseUrl..."
        $headers = @{ "User-Agent" = "wreq-installer" }
        Invoke-WebRequest -UseBasicParsing -Uri $zipUrl -OutFile $tempZip -Headers $headers
        Invoke-WebRequest -UseBasicParsing -Uri $shaUrl -OutFile $tempSha -Headers $headers

        $shaRaw = (Get-Content -Raw -Path $tempSha)
        if ($null -eq $shaRaw) {
            throw "wreq: empty checksum file $asset.sha256"
        }
        $shaLine = $shaRaw.Trim([char]0xFEFF, ' ', "`t", "`r", "`n")
        if ($shaLine -notmatch '^([0-9a-fA-F]{64})\s+\*?(\S+)$') {
            throw "wreq: invalid checksum format in $asset.sha256"
        }
        $expectedSha = $Matches[1].ToLowerInvariant()
        $expectedName = $Matches[2]
        if ($expectedName -ne $asset) {
            throw "wreq: checksum filename mismatch (expected '$asset', got '$expectedName')"
        }

        $actualSha = (Get-FileHash -Algorithm SHA256 -Path $tempZip).Hash.ToLowerInvariant()
        if ($expectedSha -ne $actualSha) {
            throw "wreq: SHA-256 verification failed (expected $expectedSha, got $actualSha)"
        }
        Write-Host "Verified SHA-256: $actualSha"

        New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
        Expand-Archive -Path $tempZip -DestinationPath $stageDir -Force

        $stagedExe = Join-Path $stageDir "wreq.exe"
        if (-not (Test-Path -LiteralPath $stagedExe)) {
            throw "wreq: wreq.exe not found inside $asset"
        }

        $versionOut = @(& $stagedExe --version 2>&1)
        $checkExit = if (Test-Path variable:global:LASTEXITCODE) { $global:LASTEXITCODE } else { 0 }
        $installedVersion = if ($versionOut.Count -gt 0) { [string]$versionOut[0] } else { "" }
        if ($checkExit -ne 0 -or [string]::IsNullOrWhiteSpace($installedVersion)) {
            throw "wreq: extracted binary failed self-check (--version exit $checkExit)"
        }
        $installedVersion = $installedVersion.Trim()

        if (-not (Test-Path -LiteralPath $InstallDir)) {
            New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        }

        Copy-Item -LiteralPath $stagedExe -Destination $stageExeInstall -Force
        Move-Item -LiteralPath $stageExeInstall -Destination $exePath -Force

        $normDir = if ($InstallDir.Length -gt 3) { $InstallDir.TrimEnd('\', '/') } else { $InstallDir }
        $userPathRaw = [Environment]::GetEnvironmentVariable("Path", "User")
        $userEntries = @()
        if ($userPathRaw) {
            $userEntries = @($userPathRaw -split ";" | Where-Object { $_ -and $_.Trim() -ne "" })
        }
        $inUserPath = $false
        foreach ($entry in $userEntries) {
            $expanded = [Environment]::ExpandEnvironmentVariables($entry.Trim())
            if ($expanded.Length -gt 3) { $expanded = $expanded.TrimEnd('\', '/') }
            if ($expanded -ieq $normDir) {
                $inUserPath = $true
                break
            }
        }
        if (-not $inUserPath) {
            $newUserPath = (@($userEntries + $InstallDir) -join ";")
            [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
            Write-Host "Added $InstallDir to User PATH."
        }

        $sessionEntries = @()
        if ($env:Path) {
            $sessionEntries = @($env:Path -split ";" | Where-Object { $_ -and $_.Trim() -ne "" })
        }
        $inSessionPath = $false
        foreach ($entry in $sessionEntries) {
            $expanded = [Environment]::ExpandEnvironmentVariables($entry.Trim())
            if ($expanded.Length -gt 3) { $expanded = $expanded.TrimEnd('\', '/') }
            if ($expanded -ieq $normDir) {
                $inSessionPath = $true
                break
            }
        }
        if (-not $inSessionPath) {
            $env:Path = (@($sessionEntries + $InstallDir) -join ";")
        }

        Write-Host "$installedVersion installed at $exePath"
        $resolved = Get-Command wreq -ErrorAction SilentlyContinue
        if ($resolved -and ($resolved.Source -ine $exePath)) {
            Write-Host "Note: 'wreq' in PATH currently resolves to $($resolved.Source) before $exePath"
        }
    } finally {
        if (Test-Path -LiteralPath $stageExeInstall) {
            Remove-Item -LiteralPath $stageExeInstall -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
} @args
