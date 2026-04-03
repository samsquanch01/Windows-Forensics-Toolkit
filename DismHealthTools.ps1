<# 
    DismHealthTools.ps1
    Forensic-grade DISM health requirement validator

    Exposes:
      - Test-DISMHealth

    Features:
      - Online or offline image analysis
      - Automatic SOFTWARE hive mount/unmount (HKLM\OFFSOFT)
      - Edition / ProductName / ReleaseId / Build info extraction
      - OSGUID extraction (where present)
      - JSON / CSV export
      - WinRE-safe mode (no DISM.exe calls)
#>

param()

function Test-DISMHealth {
    [CmdletBinding()]
    param(
        [string]$OfflineImage = $null,
        [string]$SourcePath = $null,
        [string]$SoftwareHivePath = $null,
        [switch]$WinRESafe,
        [string]$JsonOut = $null,
        [string]$CsvOut = $null
    )

    # -------------------------------
    # Color helpers
    # -------------------------------
    function W-OK($msg)   { Write-Host "[OK]     $msg" -ForegroundColor Green }
    function W-WARN($msg) { Write-Host "[WARN]   $msg" -ForegroundColor Yellow }
    function W-FAIL($msg) { Write-Host "[FAIL]   $msg" -ForegroundColor Red }
    function W-INFO($msg) { Write-Host "[INFO]   $msg" -ForegroundColor Cyan }

    $result = [ordered]@{
        Mode                = $null
        WinDir              = $null
        WinSxSExists        = $false
        ServicingStackOK    = $false
        DismCoreOK          = $false
        PendingOperations   = $false
        CBSLogPresent       = $false
        CBSIndicatesCorrupt = $false
        ManifestErrors      = $false
        DismOperational     = $null
        RepairSourcePath    = $SourcePath
        RepairSourceOK      = $false
        SoftwareHivePath    = $null
        SoftwareHiveMounted = $false
        Edition             = $null
        ProductName         = $null
        ReleaseId           = $null
        DisplayVersion      = $null
        CurrentBuild        = $null
        BuildLabEx          = $null
        OSGUID              = $null
    }

    # -------------------------------
    # Resolve paths
    # -------------------------------
    if ($OfflineImage) {
        $WinDir    = Join-Path $OfflineImage "Windows"
        $WinSxS    = Join-Path $WinDir "WinSxS"
        $Servicing = Join-Path $WinDir "Servicing"
        $System32  = Join-Path $WinDir "System32"
        $result.Mode   = "Offline"
        $result.WinDir = $WinDir
        W-INFO "Running in OFFLINE mode: $OfflineImage"
    } else {
        $WinDir    = $env:SystemRoot
        $WinSxS    = "$env:SystemRoot\WinSxS"
        $Servicing = "$env:SystemRoot\Servicing"
        $System32  = "$env:SystemRoot\System32"
        $result.Mode   = "Online"
        $result.WinDir = $WinDir
        W-INFO "Running in ONLINE mode"
    }

    # -------------------------------
    # SOFTWARE hive path resolution
    # -------------------------------
    if (-not $SoftwareHivePath) {
        $defaultHive = Join-Path $WinDir "System32\Config\SOFTWARE"
        Write-Host ""
        Write-Host "Enter path to SOFTWARE registry hive" -ForegroundColor Cyan
        Write-Host "Press ENTER to use default:" -ForegroundColor Cyan
        Write-Host "  $defaultHive" -ForegroundColor DarkGray
        $SoftwareHivePath = Read-Host "SOFTWARE hive path"
        if ([string]::IsNullOrWhiteSpace($SoftwareHivePath)) {
            $SoftwareHivePath = $defaultHive
            W-INFO "Using default hive path: $SoftwareHivePath"
        } else {
            $SoftwareHivePath = $SoftwareHivePath.Trim('"')
            W-INFO "Using user-specified hive path: $SoftwareHivePath"
        }
    } else {
        $SoftwareHivePath = $SoftwareHivePath.Trim('"')
        W-INFO "Using provided hive path: $SoftwareHivePath"
    }

    $result.SoftwareHivePath = $SoftwareHivePath

    if (-not (Test-Path $SoftwareHivePath)) {
        W-FAIL "SOFTWARE hive not found at: $SoftwareHivePath"
    } else {
        W-OK "SOFTWARE hive located"
    }

    # -------------------------------
    # 1. Check WinSxS existence
    # -------------------------------
    if (Test-Path $WinSxS) {
        $result.WinSxSExists = $true
        W-OK "WinSxS directory exists"
    } else {
        W-FAIL "WinSxS directory missing — DISM cannot report healthy"
    }

    # -------------------------------
    # 2. Check Servicing Stack
    # -------------------------------
    $SSU = Get-ChildItem "$Servicing\Version" -ErrorAction SilentlyContinue
    if ($SSU) {
        $result.ServicingStackOK = $true
        W-OK "Servicing Stack appears present"
    } else {
        W-FAIL "Servicing Stack missing or unreadable"
    }

    # -------------------------------
    # 3. Check DISM Core Components
    # -------------------------------
    $DismCoreItems = @(
        "$System32\Dism\DismApi.dll",
        "$System32\Dism\DismCore.dll",
        "$System32\Dism\Providers"
    )

    $dismCoreAllOK = $true
    foreach ($item in $DismCoreItems) {
        if (Test-Path $item) {
            W-OK "DISM component present: $item"
        } else {
            W-FAIL "Missing DISM component: $item"
            $dismCoreAllOK = $false
        }
    }
    $result.DismCoreOK = $dismCoreAllOK

    # -------------------------------
    # 4. Check for Pending Operations
    # -------------------------------
    $PendingXml = Join-Path $WinDir "winsxs\pending.xml"
    if (Test-Path $PendingXml) {
        $result.PendingOperations = $true
        W-WARN "Pending operations detected (pending.xml exists)"
    } else {
        W-OK "No pending operations"
    }

    # -------------------------------
    # 5. Check CBS corruption flags
    # -------------------------------
    $CBSLog = Join-Path $WinDir "Logs\CBS\CBS.log"
    if (Test-Path $CBSLog) {
        $result.CBSLogPresent = $true
        $Corrupt = Select-String -Path $CBSLog -Pattern "corrupt|0x800f0831|0x800f081f|manifest" -SimpleMatch -ErrorAction SilentlyContinue
        if ($Corrupt) {
            $result.CBSIndicatesCorrupt = $true
            W-FAIL "CBS log indicates corruption or missing sources"
        } else {
            W-OK "CBS log shows no corruption indicators"
        }
    } else {
        W-WARN "CBS log missing — cannot evaluate corruption flags"
    }

    # -------------------------------
    # 6. Check manifest parse errors
    # -------------------------------
    if (Test-Path $CBSLog) {
        $ManifestErrors = Select-String -Path $CBSLog -Pattern "Failed to parse manifest" -SimpleMatch -ErrorAction SilentlyContinue
        if ($ManifestErrors) {
            $result.ManifestErrors = $true
            W-FAIL "Manifest parse errors detected"
        } else {
            W-OK "No manifest parse errors found"
        }
    }

    # -------------------------------
    # 7. Check DISM operational status (skip in WinRE-safe)
    # -------------------------------
    if ($WinRESafe) {
        $result.DismOperational = $null
        W-WARN "WinRE-safe mode: skipping DISM.exe invocation"
    } else {
        try {
            $null = dism.exe /Online /Cleanup-Image /CheckHealth 2>&1
            if ($LASTEXITCODE -eq 0) {
                $result.DismOperational = $true
                W-OK "DISM operational"
            } else {
                $result.DismOperational = $false
                W-FAIL "DISM returned non-zero exit code: $LASTEXITCODE"
            }
        } catch {
            $result.DismOperational = $false
            W-FAIL "DISM could not be executed"
        }
    }

    # -------------------------------
    # 8. Check repair source availability
    # -------------------------------
    if ($SourcePath) {
        if (Test-Path $SourcePath) {
            $result.RepairSourceOK = $true
            W-OK "Repair source path exists: $SourcePath"
        } else {
            W-FAIL "Repair source path missing: $SourcePath"
        }
    } else {
        W-WARN "No repair source specified"
    }

    # -------------------------------
    # 9. Mount SOFTWARE hive and extract info
    # -------------------------------
    $mounted = $false
    $offKey  = "HKLM\OFFSOFT"

    if (Test-Path $SoftwareHivePath) {
        try {
            reg.exe load $offKey $SoftwareHivePath > $null 2>&1
            if ($LASTEXITCODE -eq 0) {
                $mounted = $true
                $result.SoftwareHiveMounted = $true
                W-OK "SOFTWARE hive mounted at $offKey"
            } else {
                W-FAIL "Failed to mount SOFTWARE hive (exit code $LASTEXITCODE)"
            }
        } catch {
            W-FAIL "Exception while mounting SOFTWARE hive: $_"
        }
    }

    if ($mounted) {
        try {
            $osKeyPath = "Registry::HKLM\OFFSOFT\Microsoft\Windows NT\CurrentVersion"
            if (Test-Path $osKeyPath) {
                $osKey = Get-Item $osKeyPath
                $props = Get-ItemProperty $osKeyPath

                $result.Edition        = $props.EditionID
                $result.ProductName    = $props.ProductName
                $result.ReleaseId      = $props.ReleaseId
                $result.DisplayVersion = $props.DisplayVersion
                $result.CurrentBuild   = $props.CurrentBuild
                $result.BuildLabEx     = $props.BuildLabEx

                if ($props.PSObject.Properties.Name -contains "OSGUID") {
                    $result.OSGUID = $props.OSGUID
                }

                W-OK "Extracted OS info from SOFTWARE hive"
                if ($result.ProductName)    { W-INFO "ProductName: $($result.ProductName)" }
                if ($result.Edition)        { W-INFO "EditionID:   $($result.Edition)" }
                if ($result.DisplayVersion) { W-INFO "DisplayVer:  $($result.DisplayVersion)" }
                if ($result.ReleaseId)      { W-INFO "ReleaseId:   $($result.ReleaseId)" }
                if ($result.CurrentBuild)   { W-INFO "Build:       $($result.CurrentBuild)" }
                if ($result.BuildLabEx)     { W-INFO "BuildLabEx:  $($result.BuildLabEx)" }
                if ($result.OSGUID)         { W-INFO "OSGUID:      $($result.OSGUID)" }
            } else {
                W-WARN "OS version key not found in mounted hive"
            }
        } catch {
            W-FAIL "Exception while reading SOFTWARE hive: $_"
        } finally {
            reg.exe unload $offKey > $null 2>&1
            if ($LASTEXITCODE -eq 0) {
                W-OK "SOFTWARE hive unmounted from $offKey"
            } else {
                W-WARN "Failed to unmount SOFTWARE hive (exit code $LASTEXITCODE)"
            }
        }
    }

    # -------------------------------
    # Export options
    # -------------------------------
    if ($JsonOut) {
        try {
            $result | ConvertTo-Json -Depth 4 | Out-File -Encoding UTF8 -FilePath $JsonOut
            W-OK "JSON report written to: $JsonOut"
        } catch {
            W-FAIL "Failed to write JSON report: $_"
        }
    }

    if ($CsvOut) {
        try {
            # Convert ordered hashtable to single-object for CSV
            $obj = New-Object PSObject -Property $result
            $obj | Export-Csv -NoTypeInformation -Path $CsvOut -Encoding UTF8
            W-OK "CSV report written to: $CsvOut"
        } catch {
            W-FAIL "Failed to write CSV report: $_"
        }
    }

    W-INFO "DISM Health Check Complete"

    # Return structured object
    return [PSCustomObject]$result
}

Export-ModuleMember -Function Test-DISMHealth -ErrorAction SilentlyContinue