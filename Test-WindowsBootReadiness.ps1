<#
    Test-WindowsBootReadiness.ps1

    Mounts and scans core registry hives of an offline Windows install
    to check for boot-critical structures.

    Hives:
      - SYSTEM
      - SOFTWARE
      - SAM
      - SECURITY
      - DEFAULT

    Optional:
      - BCD store sanity check

    Usage:
      .\Test-WindowsBootReadiness.ps1 -WindowsRoot "D:\"

    WindowsRoot should be the root that contains \Windows
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$WindowsRoot
)

# -------------------------------
# Helpers
# -------------------------------
function W-OK   ($m) { Write-Host "[OK]     $m" -ForegroundColor Green }
function W-WARN ($m) { Write-Host "[WARN]   $m" -ForegroundColor Yellow }
function W-FAIL ($m) { Write-Host "[FAIL]   $m" -ForegroundColor Red }
function W-INFO ($m) { Write-Host "[INFO]   $m" -ForegroundColor Cyan }

$WindowsRoot = $WindowsRoot.TrimEnd('\','/')
$WinDir      = Join-Path $WindowsRoot "Windows"
$ConfigDir   = Join-Path $WinDir "System32\Config"

if (-not (Test-Path $WinDir)) {
    W-FAIL "Windows directory not found at: $WinDir"
    return
}

W-INFO "Analyzing offline Windows at: $WindowsRoot"

# -------------------------------
# Hive definitions
# -------------------------------
$hives = @(
    @{ Name = "SYSTEM";   File = "SYSTEM";   MountKey = "HKLM\OFF_SYSTEM";   Root = "Registry::HKLM\OFF_SYSTEM"  },
    @{ Name = "SOFTWARE"; File = "SOFTWARE"; MountKey = "HKLM\OFF_SOFTWARE"; Root = "Registry::HKLM\OFF_SOFTWARE"},
    @{ Name = "SAM";      File = "SAM";      MountKey = "HKLM\OFF_SAM";      Root = "Registry::HKLM\OFF_SAM"     },
    @{ Name = "SECURITY"; File = "SECURITY"; MountKey = "HKLM\OFF_SECURITY"; Root = "Registry::HKLM\OFF_SECURITY"},
    # DEFAULT is a user hive; mount under HKU
    @{ Name = "DEFAULT";  File = "DEFAULT";  MountKey = "HKU\OFF_DEFAULT";   Root = "Registry::HKU\OFF_DEFAULT"  }
)

$state = [ordered]@{
    WindowsRoot          = $WindowsRoot
    WinDir               = $WinDir
    Hives                = @()
    BCDChecked           = $false
    BCDPresent           = $false
    BCDReadable          = $false
    BootReadyLikely      = $true
}

$mounted = @()

# -------------------------------
# Mount hives
# -------------------------------
foreach ($h in $hives) {
    $filePath = Join-Path $ConfigDir $h.File
    $entry = [ordered]@{
        Name           = $h.Name
        Path           = $filePath
        MountKey       = $h.MountKey
        Mounted        = $false
        Exists         = $false
        StructuralOK   = $false
        Notes          = @()
    }

    if (-not (Test-Path $filePath)) {
        W-FAIL "Hive $($h.Name) missing: $filePath"
        $entry.Exists = $false
        $state.Hives += [PSCustomObject]$entry
        $state.BootReadyLikely = $false
        continue
    }

    $entry.Exists = $true
    W-OK "Hive $($h.Name) found: $filePath"

    try {
        reg.exe load $h.MountKey $filePath > $null 2>&1
        if ($LASTEXITCODE -eq 0) {
            $entry.Mounted = $true
            $mounted += $h
            W-OK "Hive $($h.Name) mounted at $($h.MountKey)"
        } else {
            W-FAIL "Failed to mount hive $($h.Name) (exit code $LASTEXITCODE)"
            $state.BootReadyLikely = $false
        }
    } catch {
        W-FAIL "Exception mounting hive $($h.Name): $_"
        $state.BootReadyLikely = $false
    }

    $state.Hives += [PSCustomObject]$entry
}

# Helper to update hive entry
function Update-HiveState {
    param(
        [string]$Name,
        [bool]$StructuralOK,
        [string]$Note
    )
    $hiveObj = $state.Hives | Where-Object { $_.Name -eq $Name }
    if ($hiveObj) {
        $hiveObj.StructuralOK = $StructuralOK
        if ($Note) {
            $hiveObj.Notes += $Note
        }
    }
}

# -------------------------------
# Structural checks
# -------------------------------

# SYSTEM hive: absolutely critical
$sysRoot = "Registry::HKLM\OFF_SYSTEM"
if (Test-Path $sysRoot) {
    $ok = $true

    $selectKey = Join-Path $sysRoot "Select"
    if (-not (Test-Path $selectKey)) {
        W-FAIL "SYSTEM: 'Select' key missing"
        Update-HiveState -Name "SYSTEM" -StructuralOK $false -Note "Select key missing"
        $ok = $false
    } else {
        $sel = Get-ItemProperty $selectKey -ErrorAction SilentlyContinue
        if (-not $sel.Current) {
            W-WARN "SYSTEM: 'Select\Current' value missing"
            Update-HiveState -Name "SYSTEM" -StructuralOK $false -Note "Select\Current missing"
            $ok = $false
        } else {
            W-OK "SYSTEM: Select\Current = $($sel.Current)"
        }
    }

    # Check at least one ControlSet
    $cs = Get-ChildItem $sysRoot -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "ControlSet00\d" }
    if (-not $cs) {
        W-FAIL "SYSTEM: No ControlSet00x keys found"
        Update-HiveState -Name "SYSTEM" -StructuralOK $false -Note "No ControlSet00x keys"
        $ok = $false
    } else {
        W-OK "SYSTEM: Found ControlSet(s): $((($cs | Select-Object -ExpandProperty PSChildName) -join ', '))"
    }

    # Session Manager / SubSystems / Windows
    $subsysKey = Join-Path $sysRoot "CurrentControlSet\Control\Session Manager\SubSystems"
    if (-not (Test-Path $subsysKey)) {
        W-FAIL "SYSTEM: Session Manager\\SubSystems key missing"
        Update-HiveState -Name "SYSTEM" -StructuralOK $false -Note "SubSystems key missing"
        $ok = $false
    } else {
        $subProps = Get-ItemProperty $subsysKey -ErrorAction SilentlyContinue
        if (-not $subProps.Windows) {
            W-FAIL "SYSTEM: SubSystems\\Windows value missing"
            Update-HiveState -Name "SYSTEM" -StructuralOK $false -Note "SubSystems\\Windows missing"
            $ok = $false
        } else {
            W-OK "SYSTEM: SubSystems\\Windows present"
        }
    }

    if ($ok) {
        Update-HiveState -Name "SYSTEM" -StructuralOK $true -Note "Core boot structures present"
    } else {
        $state.BootReadyLikely = $false
    }
} else {
    W-FAIL "SYSTEM hive not mounted; cannot evaluate"
    $state.BootReadyLikely = $false
}

# SOFTWARE hive: OS identity
$softRoot = "Registry::HKLM\OFF_SOFTWARE"
if (Test-Path $softRoot) {
    $ok = $true
    $cvKey = Join-Path $softRoot "Microsoft\Windows NT\CurrentVersion"
    if (-not (Test-Path $cvKey)) {
        W-FAIL "SOFTWARE: 'Windows NT\\CurrentVersion' missing"
        Update-HiveState -Name "SOFTWARE" -StructuralOK $false -Note "CurrentVersion missing"
        $ok = $false
    } else {
        $cv = Get-ItemProperty $cvKey -ErrorAction SilentlyContinue
        $pn = $cv.ProductName
        $ed = $cv.EditionID
        $cb = $cv.CurrentBuild
        W-OK "SOFTWARE: ProductName='$pn', EditionID='$ed', Build='$cb'"
        Update-HiveState -Name "SOFTWARE" -StructuralOK $true -Note "OS identity present"
    }

    if (-not $ok) { $state.BootReadyLikely = $false }
} else {
    W-FAIL "SOFTWARE hive not mounted; cannot evaluate"
    $state.BootReadyLikely = $false
}

# DEFAULT hive: default user profile shell basics
$defRoot = "Registry::HKU\OFF_DEFAULT"
if (Test-Path $defRoot) {
    $ok = $true
    $desktopKey = Join-Path $defRoot "Control Panel\Desktop"
    if (-not (Test-Path $desktopKey)) {
        W-WARN "DEFAULT: 'Control Panel\\Desktop' missing (non-fatal for boot, but unusual)"
        Update-HiveState -Name "DEFAULT" -StructuralOK $false -Note "Desktop key missing"
        $ok = $false
    } else {
        W-OK "DEFAULT: Control Panel\\Desktop present"
        Update-HiveState -Name "DEFAULT" -StructuralOK $true -Note "Basic profile structure present"
    }
} else {
    W-WARN "DEFAULT hive not mounted; skipping profile checks"
}

# SAM & SECURITY: presence is the main requirement here
foreach ($name in "SAM","SECURITY") {
    $root = "Registry::HKLM\OFF_$name"
    if (Test-Path $root) {
        W-OK "$name hive mounted"
        Update-HiveState -Name $name -StructuralOK $true -Note "Hive present"
    } else {
        W-FAIL "$name hive not mounted"
        Update-HiveState -Name $name -StructuralOK $false -Note "Hive not mounted"
        $state.BootReadyLikely = $false
    }
}

# -------------------------------
# BCD check (optional but important)
# -------------------------------
$possibleBcd = @(
    Join-Path $WindowsRoot "Boot\BCD"),
    Join-Path $WindowsRoot "EFI\Microsoft\Boot\BCD"
) | Where-Object { Test-Path $_ }

if ($possibleBcd.Count -gt 0) {
    $state.BCDChecked = $true
    $state.BCDPresent = $true
    W-OK "BCD store found at: $($possibleBcd -join ', ')"

    # Light sanity: try bcdedit if available
    if (Get-Command bcdedit.exe -ErrorAction SilentlyContinue) {
        try {
            $bcdOut = bcdedit.exe /store $possibleBcd[0] /enum {bootmgr} 2>&1
            if ($LASTEXITCODE -eq 0) {
                $state.BCDReadable = $true
                W-OK "BCD store appears readable (bootmgr entry enumerated)"
            } else {
                W-WARN "BCD store present but bcdedit returned code $LASTEXITCODE"
            }
        } catch {
            W-WARN "Exception while querying BCD: $_"
        }
    } else {
        W-WARN "bcdedit.exe not available; BCD not deeply validated"
    }
} else {
    $state.BCDChecked = $true
    $state.BCDPresent = $false
    W-FAIL "No BCD store found under $WindowsRoot\Boot or $WindowsRoot\EFI\Microsoft\Boot"
    $state.BootReadyLikely = $false
}

# -------------------------------
# Unmount hives
# -------------------------------
foreach ($h in $mounted) {
    try {
        reg.exe unload $h.MountKey > $null 2>&1
        if ($LASTEXITCODE -eq 0) {
            W-OK "Hive $($h.Name) unmounted from $($h.MountKey)"
        } else {
            W-WARN "Failed to unmount hive $($h.Name) (exit code $LASTEXITCODE)"
        }
    } catch {
        W-WARN "Exception unmounting hive $($h.Name): $_"
    }
}

W-INFO "Boot readiness analysis complete"
if ($state.BootReadyLikely) {
    W-OK "Conclusion: Core registry structures for boot appear PRESENT (not a guarantee, but structurally sound)."
} else {
    W-FAIL "Conclusion: One or more critical structures are missing or broken; boot is unlikely without repair."
}

# Return structured state
[PSCustomObject]$state