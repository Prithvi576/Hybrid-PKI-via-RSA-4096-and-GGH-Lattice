# Shared discovery; no machine-specific path is required by the build.
function Get-ScadaTools {
    $cmakeCommand = Get-Command cmake -ErrorAction SilentlyContinue
    $cmake = if ($cmakeCommand) { $cmakeCommand.Source } else { $null }
    if (-not $cmake -and $env:ProgramFiles) {
        $candidate = Join-Path $env:ProgramFiles 'CMake\bin\cmake.exe'
        if (Test-Path -LiteralPath $candidate) { $cmake = $candidate }
    }
    if ($cmake) {
        $versionText = (& $cmake --version | Select-Object -First 1)
        if ($versionText -notmatch '(\d+\.\d+\.\d+)' -or [version]$Matches[1] -lt [version]'3.25.0') { $cmake = $null }
    }
    $compilerCandidates = @()
    if ($env:SCADA_TOOLCHAIN) { $compilerCandidates += Join-Path $env:SCADA_TOOLCHAIN 'bin\g++.exe' }
    $compilerCandidates += "$env:SystemDrive\mingw64\bin\g++.exe"
    $compilerCommand = Get-Command g++ -ErrorAction SilentlyContinue
    if ($compilerCommand) { $compilerCandidates += $compilerCommand.Source }
    $packages = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'
    if (Test-Path -LiteralPath $packages) {
        foreach ($package in Get-ChildItem -LiteralPath $packages -Directory -Filter 'BrechtSanders.WinLibs*') {
            $candidate = Join-Path $package.FullName 'mingw64\bin\g++.exe'
            if (Test-Path -LiteralPath $candidate) { $compilerCandidates += $candidate }
            else { $compilerCandidates += @(Get-ChildItem -LiteralPath $package.FullName -Filter 'g++.exe' -File -Recurse | Select-Object -ExpandProperty FullName) }
        }
    }
    $compiler = $null
    foreach ($candidate in $compilerCandidates | Select-Object -Unique) {
        if (-not (Test-Path -LiteralPath $candidate)) { continue }
        $version = (& $candidate -dumpversion 2>$null | Out-String).Trim()
        $machine = (& $candidate -dumpmachine 2>$null | Out-String).Trim()
        if ($version -match '^(\d+)(\.|$)' -and [int]$Matches[1] -ge 11 -and $machine -like 'x86_64*') {
            $compiler = $candidate; break
        }
    }
    $opensslRoots = @($env:OPENSSL_ROOT_DIR, "$env:ProgramFiles\OpenSSL-Win64", "$env:SystemDrive\OpenSSL-Win64")
    $opensslCommand = Get-Command openssl -ErrorAction SilentlyContinue
    if ($opensslCommand) { $opensslRoots += Split-Path -Parent (Split-Path -Parent $opensslCommand.Source) }
    $opensslRoot = $null
    foreach ($candidate in $opensslRoots | Where-Object { $_ } | Select-Object -Unique) {
        if ((Test-Path -LiteralPath (Join-Path $candidate 'include\openssl\evp.h')) -and
            (Test-Path -LiteralPath (Join-Path $candidate 'bin\openssl.exe')) -and
            @(Get-ChildItem -LiteralPath (Join-Path $candidate 'bin') -Filter 'libcrypto*-x64.dll' -ErrorAction SilentlyContinue).Count -and
            @(Get-ChildItem -LiteralPath (Join-Path $candidate 'bin') -Filter 'libssl*-x64.dll' -ErrorAction SilentlyContinue).Count) {
            $opensslRoot = $candidate; break
        }
    }
    $toolchain = if ($compiler) { Split-Path -Parent (Split-Path -Parent $compiler) } else { $null }
    $edge = $null
    foreach ($directory in @(${env:ProgramFiles(x86)}, $env:ProgramFiles, $env:LOCALAPPDATA) | Where-Object { $_ }) {
        $candidate = Join-Path $directory 'Microsoft\Edge\Application\msedge.exe'
        if (Test-Path -LiteralPath $candidate) { $edge = $candidate; break }
    }
    [pscustomobject]@{ CMake=$cmake; Compiler=$compiler; Toolchain=$toolchain; OpenSslRoot=$opensslRoot; Edge=$edge }
}

function Reset-ScadaCacheIfMoved {
    param([string]$ProjectRoot, [string]$BuildDirectory, [string]$Compiler, [string]$OpenSslRoot)
    $cache = Join-Path $BuildDirectory 'CMakeCache.txt'
    if (-not (Test-Path -LiteralPath $cache)) { return }
    $raw = Get-Content -LiteralPath $cache -Raw
    $expected = @{
        CMAKE_HOME_DIRECTORY = $ProjectRoot
        CMAKE_CXX_COMPILER = $Compiler
        OPENSSL_ROOT_DIR = $OpenSslRoot
    }
    $stale = $false
    foreach ($name in $expected.Keys) {
        $match = [regex]::Match($raw, '(?m)^' + $name + ':[^=]*=(.*)\r?$')
        if (-not $match.Success -or $match.Groups[1].Value.Trim().Replace('\','/').TrimEnd('/') -ine $expected[$name].Replace('\','/').TrimEnd('/')) { $stale = $true }
    }
    if (-not $stale) { return }
    Write-Host '[INFO] Location/dependencies changed; replacing generated CMake metadata. Saved app data is preserved.'
    # Delete only known generated metadata, after checking its resolved target.
    $resolvedBuild = [IO.Path]::GetFullPath($BuildDirectory).TrimEnd('\')
    $resolvedRoot = [IO.Path]::GetFullPath($ProjectRoot).TrimEnd('\')
    if ($resolvedBuild -ine (Join-Path $resolvedRoot 'build')) { throw 'Refusing to reset metadata outside the root build directory.' }
    foreach ($name in @('CMakeCache.txt','CMakeFiles','openssl-mingw')) {
        $target = [IO.Path]::GetFullPath((Join-Path $resolvedBuild $name))
        if (-not $target.StartsWith($resolvedBuild + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid cache target' }
        if (Test-Path -LiteralPath $target) {
            $item = Get-Item -LiteralPath $target -Force
            if ($item.LinkType -in @('SymbolicLink','Junction')) { throw "Refusing to follow cache link: $target" }
            Remove-Item -LiteralPath $target -Recurse -Force
        }
    }
}
