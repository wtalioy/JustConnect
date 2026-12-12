param(
    [Parameter(Mandatory)][string]$Payload,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][ValidateSet('x64', 'arm64')][string]$Architecture,
    [Parameter(Mandatory)][string]$OutputName
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Installer smoke test requires a disposable GitHub runner' }

function Invoke-Setup($File, $Arguments) {
    $process = Start-Process -FilePath $File -ArgumentList $Arguments -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "$File exited with code $($process.ExitCode)" }
}

# Use the same official x86 compiler on both native Windows runners.
$compilerSetup = Join-Path $env:RUNNER_TEMP 'innosetup-7.1.1-x86.exe'
Invoke-WebRequest 'https://github.com/jrsoftware/issrc/releases/download/is-7_1_1/innosetup-7.1.1-x86.exe' -OutFile $compilerSetup
if ((Get-FileHash -LiteralPath $compilerSetup).Hash -ne '03446e46f5da932e408881168c01afc59cc667cb5bc927d839c5526ace5cc0d3') {
    throw 'Inno Setup compiler download differs from the pinned release'
}
$compilerDir = Join-Path $env:RUNNER_TEMP 'inno-compiler'
$silent = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-'
Invoke-Setup $compilerSetup "$silent /CURRENTUSER /DIR=`"$compilerDir`""

$payloadRoot = (Resolve-Path -LiteralPath $Payload).Path
$machine = if ($Architecture -eq 'x64') { 'x64os' } else { 'arm64' }
$outDir = (Get-Location).Path
& (Join-Path $compilerDir 'ISCC.exe') "/DPayload=$payloadRoot" "/DAppVersion=$Version" "/DTargetArchitecture=$machine" `
    "/O$outDir" "/F$OutputName" (Join-Path $PSScriptRoot 'windows-installer.iss')

$installer = Join-Path $outDir "$OutputName.exe"
$shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) 'JustConnect.lnk'
function Test-InstalledApp($App, $Options, $StartMenu) {
    if ((Test-Path -LiteralPath $App) -or (Test-Path -LiteralPath $shortcut)) { throw 'Installer smoke test requires a clean user profile' }
    Invoke-Setup $installer "$silent $Options"
    $exe = Join-Path $App 'JustConnect.exe'
    $uninstallLog = Join-Path $env:RUNNER_TEMP "justconnect-uninstall-$StartMenu.log"
    try {
        if ((Test-Path -LiteralPath $shortcut) -ne $StartMenu) { throw 'Start menu shortcut did not match the selected task' }
        foreach ($file in Get-ChildItem -LiteralPath $payloadRoot -Recurse -File) {
            $relative = [IO.Path]::GetRelativePath($payloadRoot, $file.FullName)
            $installed = Join-Path $App $relative
            if ((Get-FileHash -LiteralPath $installed).Hash -ne (Get-FileHash -LiteralPath $file.FullName).Hash) {
                throw "Installed file differs from the verified portable payload: $relative"
            }
        }
        $result = & $exe --core-self-test | ConvertFrom-Json
        if (!$result.ok -or $result.application_version -ne $Version -or $result.core.build.revision -ne $env:GITHUB_SHA) {
            throw 'Installed application failed its version and core self-test'
        }
        # Exercise the updater switch in a disposable runner without an active tunnel.
        $blocker = Start-Process -FilePath $env:ComSpec -ArgumentList '/c ping -n 4 127.0.0.1 > nul' -PassThru -WindowStyle Hidden
        $resume = [int]$StartMenu
        $expectedRestart = if ($resume) { '--update-reconnect' } else { '--update-installed' }
        $upgrade = Start-Process -FilePath $installer -ArgumentList "$silent /NOCLOSEAPPLICATIONS /JCRESUME=$resume /JCUPDATEPID=$($blocker.Id)" -PassThru
        if (!$upgrade.WaitForExit(45000) -or $upgrade.ExitCode -ne 0) { throw 'In-app update installer did not complete' }
        $deadline = [DateTime]::UtcNow.AddSeconds(10)
        do {
            $relaunched = Get-Process JustConnect -ErrorAction SilentlyContinue | Where-Object Path -eq $exe
            if (!$relaunched) { Start-Sleep -Milliseconds 100 }
        } until ($relaunched -or [DateTime]::UtcNow -ge $deadline)
        if (!$relaunched) { throw 'In-app update did not relaunch the application in its previous location' }
        try {
            $process = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$($relaunched.Id)"
            if (!$process.CommandLine.Contains($expectedRestart)) { throw "Missing update startup option $expectedRestart" }
            Write-Host "Verified update relaunch with $expectedRestart"
        } finally {
            Stop-Process -InputObject $relaunched
            $relaunched | Wait-Process -ErrorAction SilentlyContinue
        }
        if ((Test-Path -LiteralPath $shortcut) -ne $StartMenu) { throw 'In-app update changed the saved shortcut task' }
    } finally {
        Invoke-Setup (Join-Path $App 'unins000.exe') "$silent /LOG=`"$uninstallLog`""
    }
    $remaining = @($exe, $shortcut) | Where-Object { Test-Path -LiteralPath $_ }
    if ($remaining) {
        Get-Content -LiteralPath $uninstallLog -ErrorAction Continue | Write-Host
        throw "Uninstall left installed files: $($remaining -join ', ')"
    }
}
Test-InstalledApp (Join-Path $env:LOCALAPPDATA 'Programs\JustConnect') '' $true
$customDir = Join-Path $env:RUNNER_TEMP 'JustConnect alternate location'
Test-InstalledApp $customDir "/DIR=`"$customDir`" /MERGETASKS=!startmenuicon" $false

"sha256=$((Get-FileHash -LiteralPath $installer).Hash.ToLowerInvariant())" >> $env:GITHUB_OUTPUT
