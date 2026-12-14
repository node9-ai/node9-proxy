# node9 installer for Windows (PowerShell 5.1 or newer).
#
#   powershell -c "irm https://node9.ai/install.ps1 | iex"
#
# What it does, all inside your user profile, no admin rights:
#   1. Downloads Node.js (the version node9 runs on) into
#      %USERPROFILE%\.node9\runtime\node and checks it against the SHA-256 list
#      nodejs.org publishes.
#   2. Installs node9 (@node9/proxy from npm) into %USERPROFILE%\.node9\runtime\pkg.
#   3. Writes the node9 command to %USERPROFILE%\.local\bin: node9.cmd for cmd
#      and PowerShell (no .ps1, so the execution policy has nothing to block),
#      and an sh script for Git Bash. Adds that folder to your user PATH once.
#   4. Runs `node9 postinstall`: node9 setup on a new machine, or an upgrade of
#      the running background daemon on a machine already set up.
# Your own Node.js and PATH order are not touched. Running it again upgrades
# node9. If node9 is already installed with npm, it is upgraded with that npm.
#
# Source: https://github.com/node9-ai/node9-proxy/blob/main/install/install.ps1
#
# Settings for tests:
#   $env:NODE9_INSTALL_PACKAGE = '<npm spec or .tgz>'  install this instead of @node9/proxy@latest
#   $env:NODE9_INSTALL_NO_SETUP = '1'                  stop before `node9 postinstall`
#
# Everything runs inside Install-Node9, called on the last line, so a download
# cut short runs nothing. It returns instead of calling exit: under
# `irm | iex` an exit would close the user's PowerShell window.

function Install-Node9 {
  # Continue, not Stop: under Windows PowerShell 5.1, Stop turns any stderr
  # line of a native command (npm, node) into a terminating error. Cmdlets
  # that must stop the install pass -ErrorAction Stop, caught below.
  $ErrorActionPreference = 'Continue'
  $ProgressPreference = 'SilentlyContinue'  # Invoke-WebRequest is far slower with it
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

  $NodeMajor = 24
  $Mark = 'node9 launcher, written by the node9 installer'
  $UserHome = $env:USERPROFILE
  if (-not $UserHome) { Write-Host 'node9 install: USERPROFILE is not set'; return }
  $Runtime = Join-Path $UserHome '.node9\runtime'
  $NodeDir = Join-Path $Runtime 'node'
  $PkgDir = Join-Path $Runtime 'pkg'
  $Cli = Join-Path $PkgDir 'node_modules\@node9\proxy\dist\cli.js'
  $BinDir = Join-Path $UserHome '.local\bin'
  $CmdLauncher = Join-Path $BinDir 'node9.cmd'
  $ShLauncher = Join-Path $BinDir 'node9'
  $NoSetup = $env:NODE9_INSTALL_NO_SETUP -eq '1'

  function Invoke-Postinstall([string]$Node9Cmd) {
    if ($NoSetup) { return }
    & $Node9Cmd postinstall
    if ($LASTEXITCODE -ne 0) {
      # The install itself worked; only the setup step after it did not.
      Write-Host 'node9 is installed, but its setup step did not finish (see the message above).'
      Write-Host 'Check this machine with: node9 doctor'
    }
  }

  # ── Platform ──────────────────────────────────────────────────────────────
  $cpu = $env:PROCESSOR_ARCHITEW6432
  if (-not $cpu) { $cpu = $env:PROCESSOR_ARCHITECTURE }
  switch ($cpu) {
    'AMD64' { $Arch = 'x64' }
    'ARM64' { $Arch = 'arm64' }
    default {
      Write-Host "No Node.js build for this processor ($cpu)."
      Write-Host 'Install node9 with npm instead (needs Node.js 22.12 or newer): npm install -g node9-ai'
      return
    }
  }

  # ── An install this script did not write (E1) ─────────────────────────────
  # Upgraded the way it was installed, so a machine never has two copies.
  $existing = Get-Command node9 -All -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($existing -and $existing.Source) {
    $existingDir = Split-Path -Parent $existing.Source
    if (($existingDir.TrimEnd('\') -ne $BinDir.TrimEnd('\')) -and (Test-Path $Cli)) {
      # This installer's copy exists but another node9 comes first on PATH:
      # upgrade this one (postinstall moves the hooks to it) and say so.
      Write-Host "Note: $($existing.Source) comes before this installer's node9 on your PATH."
    } elseif ($existingDir.TrimEnd('\') -ne $BinDir.TrimEnd('\')) {
      $npm = Get-Command npm.cmd -ErrorAction SilentlyContinue | Select-Object -First 1
      $fromNpm = $false
      if ($npm) {
        & $npm.Source ls -g --depth=0 node9-ai *> $null
        $fromNpm = ($LASTEXITCODE -eq 0)
      }
      if ($fromNpm) {
        Write-Host "node9 is installed with npm ($($existing.Source)). Upgrading it with npm."
        $env:NPM_CONFIG_UPDATE_NOTIFIER = 'false'
        & $npm.Source install -g --no-fund --no-audit --loglevel=error node9-ai@latest | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Host 'npm could not upgrade node9. Run in cmd: npm install -g node9-ai'; return }
        # node9.cmd, not node9.ps1: the execution policy blocks the .ps1.
        $npmNode9 = Join-Path $existingDir 'node9.cmd'
        $installed = (& $npmNode9 --version 2>$null)
        Write-Host "node9 $installed is installed."
        Invoke-Postinstall $npmNode9
        return
      }
      Write-Host "node9 is already installed at $($existing.Source), not by this installer."
      Write-Host 'Upgrade it the way you installed it.'
      return
    }
  }

  $Tmp = Join-Path ([IO.Path]::GetTempPath()) ("node9-install-" + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $Tmp | Out-Null
  try {
    # ── Node.js ─────────────────────────────────────────────────────────────
    $releases = Invoke-RestMethod -UseBasicParsing -ErrorAction Stop 'https://nodejs.org/dist/index.json'
    $release = $releases | Where-Object { $_.version -like "v$NodeMajor.*" } | Select-Object -First 1
    if (-not $release) { Write-Host "node9 install: no Node.js $NodeMajor release found on nodejs.org"; return }
    $version = $release.version
    $nodeExe = Join-Path $NodeDir 'node.exe'
    $current = $null
    if (Test-Path $nodeExe) { $current = (& $nodeExe -v 2>$null) }
    if ($current -ne $version) {
      $name = "node-$version-win-$Arch"
      Write-Host "Downloading Node.js $version"
      $zip = Join-Path $Tmp "$name.zip"
      Invoke-WebRequest -UseBasicParsing -ErrorAction Stop "https://nodejs.org/dist/$version/$name.zip" -OutFile $zip
      $sums = Invoke-WebRequest -UseBasicParsing -ErrorAction Stop "https://nodejs.org/dist/$version/SHASUMS256.txt"
      $expected = ($sums.Content -split "`n" | Where-Object { $_ -match "\s$([Regex]::Escape("$name.zip"))$" } | Select-Object -First 1)
      if ($expected) { $expected = ($expected -split '\s+')[0].ToLower() }
      # .NET, not Get-FileHash or Expand-Archive: in Windows PowerShell 5.1
      # those live in script modules, which the default Restricted execution
      # policy refuses to load.
      $sha = [Security.Cryptography.SHA256]::Create()
      $stream = [IO.File]::OpenRead($zip)
      try { $actual = -join ($sha.ComputeHash($stream) | ForEach-Object { $_.ToString('x2') }) } finally { $stream.Dispose(); $sha.Dispose() }
      if (-not $expected -or $expected -ne $actual) {
        Write-Host 'node9 install: the Node.js download does not match its published checksum; nothing was installed'
        return
      }
      Add-Type -AssemblyName System.IO.Compression.FileSystem
      [IO.Compression.ZipFile]::ExtractToDirectory($zip, $Tmp)
      New-Item -ItemType Directory -Force -Path $Runtime | Out-Null
      foreach ($d in @("$NodeDir.new", "$NodeDir.old")) { if (Test-Path $d) { Remove-Item -Recurse -Force $d } }
      Move-Item (Join-Path $Tmp $name) "$NodeDir.new" -ErrorAction Stop
      $moved = $true
      if (Test-Path $NodeDir) {
        # A running node.exe cannot be moved: stop the daemon first, and retry
        # while a hook that is running right now finishes. An open agent's
        # node9 MCP server keeps node.exe running for as long as the agent
        # is open: then the current Node stays, and only node9 is upgraded.
        if (Test-Path $Cli) { & $nodeExe $Cli daemon stop *> $null }
        $moved = $false
        for ($i = 0; $i -lt 3 -and -not $moved; $i++) {
          try { Move-Item $NodeDir "$NodeDir.old" -ErrorAction Stop; $moved = $true } catch { Start-Sleep -Seconds 1 }
        }
      }
      if ($moved) {
        Move-Item "$NodeDir.new" $NodeDir -ErrorAction Stop
        if (Test-Path "$NodeDir.old") { Remove-Item -Recurse -Force "$NodeDir.old" -ErrorAction SilentlyContinue }
      } else {
        Remove-Item -Recurse -Force "$NodeDir.new" -ErrorAction SilentlyContinue
        Write-Host "Node.js $current is in use by an open agent, so it stays for now; $version comes with the next run."
      }
    }

    # ── node9 ───────────────────────────────────────────────────────────────
    $spec = $env:NODE9_INSTALL_PACKAGE
    if (-not $spec) { $spec = '@node9/proxy@latest' }
    Write-Host 'Installing node9'
    $env:NPM_CONFIG_UPDATE_NOTIFIER = 'false'
    $savedPath = $env:Path
    $env:Path = "$NodeDir;$env:Path"
    try {
      & (Join-Path $NodeDir 'npm.cmd') install -g --prefix $PkgDir --no-fund --no-audit --loglevel=error $spec | Out-Null
      $npmExit = $LASTEXITCODE
    } finally {
      $env:Path = $savedPath
    }
    if ($npmExit -ne 0 -or -not (Test-Path $Cli)) { Write-Host 'node9 install: npm could not install node9'; return }

    # ── Launchers ───────────────────────────────────────────────────────────
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    foreach ($f in @($CmdLauncher, $ShLauncher)) {
      if ((Test-Path $f) -and -not (Select-String -Path $f -SimpleMatch $Mark -Quiet)) {
        Write-Host "node9 install: $f exists and was not written by this installer; move it away and run again"
        return
      }
    }
    $noBom = New-Object Text.UTF8Encoding $false
    # %USERPROFILE% rather than the literal path: cmd reads a .cmd file in the
    # console code page, which would garble a non-ASCII user name.
    $cmdBody = "@echo off`r`nrem $Mark. Do not edit:`r`nrem run the installer again to update it.`r`n" +
      "`"%USERPROFILE%\.node9\runtime\node\node.exe`" `"%USERPROFILE%\.node9\runtime\pkg\node_modules\@node9\proxy\dist\cli.js`" %*`r`n"
    [IO.File]::WriteAllText($CmdLauncher, $cmdBody, $noBom)  # .NET calls throw on failure
    # Git Bash (where Claude Code runs hooks) runs extensionless files that
    # start with #!, not .cmd files.
    $shBody = "#!/bin/sh`n# $Mark. Do not edit:`n# run the installer again to update it.`n" +
      "home=`$(cygpath -u `"`$USERPROFILE`" 2>/dev/null || printf '%s' `"`$USERPROFILE`")`n" +
      "exec `"`$home/.node9/runtime/node/node.exe`" `"`$home/.node9/runtime/pkg/node_modules/@node9/proxy/dist/cli.js`" `"`$@`"`n"
    [IO.File]::WriteAllText($ShLauncher, $shBody, $noBom)

    # ── PATH ────────────────────────────────────────────────────────────────
    # Read the raw value: expanding %VARS% and writing it back would freeze
    # every entry that uses one.
    $envKey = Get-Item 'HKCU:\Environment'
    $rawPath = $envKey.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    $entries = @($rawPath -split ';' | Where-Object { $_ -ne '' })
    $onPath = $entries | Where-Object {
      [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') -ieq $BinDir.TrimEnd('\')
    }
    $pathAdded = $false
    if (-not $onPath) {
      $newPath = (@($entries) + '%USERPROFILE%\.local\bin') -join ';'
      Set-ItemProperty -Path 'HKCU:\Environment' -Name 'Path' -Value $newPath -Type ExpandString -ErrorAction Stop
      # Tell running programs (Explorer) that the environment changed: setting
      # and clearing a user variable broadcasts WM_SETTINGCHANGE.
      [Environment]::SetEnvironmentVariable('NODE9_INSTALLER_REFRESH', '1', 'User')
      [Environment]::SetEnvironmentVariable('NODE9_INSTALLER_REFRESH', $null, 'User')
      $pathAdded = $true
    }

    $installed = (& $CmdLauncher --version 2>$null)
    Write-Host "node9 $installed is installed."
    if ($pathAdded) {
      Write-Host "Added $BinDir to your PATH. Open a new terminal to use the node9 command,"
      Write-Host 'and restart AI agent apps that are open now (Claude, Cursor, VS Code) so they see it.'
    }
    Invoke-Postinstall $CmdLauncher
  } catch {
    Write-Host "node9 install: $($_.Exception.Message)"
  } finally {
    Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
  }
}

Install-Node9
