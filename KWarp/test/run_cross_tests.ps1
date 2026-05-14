# run_cross_tests.ps1 -- Cross-tool compatibility tests
# Tests interop between C++ KWarp-cli.exe and Python KvhWarp.py / KvhEslock tools
#
# Usage: .\test\run_cross_tests.ps1

$ErrorActionPreference = "Continue"

# ===== Paths =====
$testDir   = "e:\Git\GitHub\Kindway\KVH\KWarp\test"
$outDir    = "$testDir\out_cross"
$cli       = "e:\Git\GitHub\Kindway\KVH\KWarp\KWarp-cli.exe"
$pyWarp    = "e:\Git\repository\KvhWarp\KvhWarp.py"
$pyEslockEnc = "e:\Git\repository\KvhLocker\KvhEslock_encryptor.py"
$pyEslockDec = "e:\Git\repository\KvhLocker\KvhEslock_decryptor.py"
$pw        = "TestPass123!"

# ===== Counters =====
$script:pass = 0
$script:fail = 0
$script:skip = 0

# ===== Helpers =====

function Write-Result($label, $result) {
    switch ($result) {
        "PASS" { Write-Host "  $label : PASS" -ForegroundColor Green; $script:pass++ }
        "SKIP" { Write-Host "  $label : SKIP" -ForegroundColor Yellow; $script:skip++ }
        default { Write-Host "  $label : FAIL ($result)" -ForegroundColor Red; $script:fail++ }
    }
}

function Ensure-Dir($dir) {
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory $dir -Force | Out-Null }
}

function Clean-Dir($dir) {
    if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
    New-Item -ItemType Directory $dir -Force | Out-Null
}

function Get-Hash($file) {
    if (Test-Path $file) { return (Get-FileHash $file -Algorithm SHA256).Hash }
    return $null
}

# Python warp operates on folders; create a temp folder with a single file
function Py-WarpFile($srcFile, $pyArgs, $outFolder) {
    # Create temp folder with a copy of the source file
    $tmpFolder = "$outDir\py_warp_in"
    Clean-Dir $tmpFolder
    Copy-Item $srcFile $tmpFolder
    $fileName = [System.IO.Path]::GetFileName($srcFile)

    # Run python warp on the folder (copy mode → output goes to warped/ subfolder)
    $allArgs = @("warp", $tmpFolder, "-p", $pw, "--copy") + $pyArgs
    & python $pyWarp @allArgs 2>&1 | Out-Null

    # Find the .ks file in the warped/ output folder
    $warpedDir = "$tmpFolder\warped"
    if (-not (Test-Path $warpedDir)) {
        # Fallback: check if warp put .ks next to original (in-place mode)
        $warpedDir = $tmpFolder
    }

    $ksFile = Get-ChildItem $warpedDir -Filter "*.ks" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ksFile) {
        Ensure-Dir $outFolder
        Copy-Item $ksFile.FullName "$outFolder\$($ksFile.Name)"
        return "$outFolder\$($ksFile.Name)"
    }
    return $null
}

# Python warp in-place mode
function Py-WarpFileInplace($srcFile, $pyArgs, $outFolder) {
    $tmpFolder = "$outDir\py_warp_inplace"
    Clean-Dir $tmpFolder
    Copy-Item $srcFile $tmpFolder
    $fileName = [System.IO.Path]::GetFileName($srcFile)

    # In-place mode (default for python, no --copy)
    $allArgs = @("warp", $tmpFolder, "-p", $pw) + $pyArgs
    & python $pyWarp @allArgs 2>&1 | Out-Null

    # The .ks file replaces the original in the same folder
    $ksFile = Get-ChildItem $tmpFolder -Filter "*.ks" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ksFile) {
        Ensure-Dir $outFolder
        Copy-Item $ksFile.FullName "$outFolder\$($ksFile.Name)"
        return "$outFolder\$($ksFile.Name)"
    }
    return $null
}

# Python unwarp single file
function Py-UnwarpFile($ksFile, $outFile) {
    $result = & python $pyWarp "unwarp-file" $ksFile -p $pw 2>&1
    # unwarp-file restores to same directory with original name
    $dir = [System.IO.Path]::GetDirectoryName($ksFile)
    # Find the restored file (non-.ks file in the directory)
    $restored = Get-ChildItem $dir -File | Where-Object { $_.Extension -ne ".ks" } | Select-Object -First 1
    if ($restored) {
        Copy-Item $restored.FullName $outFile -Force
        return $true
    }
    return $false
}

# C++ warp single file (copy mode, output .ks next to original)
function Cpp-WarpFile($srcFile, $cppArgs, $outFolder) {
    $tmpFolder = "$outDir\cpp_warp_in"
    Clean-Dir $tmpFolder
    Copy-Item $srcFile $tmpFolder
    $fileName = [System.IO.Path]::GetFileName($srcFile)
    $tmpFile = "$tmpFolder\$fileName"

    $allArgs = @("warp", $tmpFile, "-p", $pw) + $cppArgs
    & $cli @allArgs 2>&1 | Out-Null

    # Find .ks output in tmpFolder
    $ksFile = Get-ChildItem $tmpFolder -Filter "*.ks" -ErrorAction SilentlyContinue |
              Where-Object { $_.Name -ne $fileName } | Select-Object -First 1
    if ($ksFile) {
        Ensure-Dir $outFolder
        Copy-Item $ksFile.FullName "$outFolder\$($ksFile.Name)"
        return "$outFolder\$($ksFile.Name)"
    }
    return $null
}

# C++ warp in-place
function Cpp-WarpFileInplace($srcFile, $cppArgs, $outFolder) {
    $tmpFolder = "$outDir\cpp_warp_inplace"
    Clean-Dir $tmpFolder
    Copy-Item $srcFile $tmpFolder
    $fileName = [System.IO.Path]::GetFileName($srcFile)
    $tmpFile = "$tmpFolder\$fileName"

    $allArgs = @("warp", $tmpFile, "-p", $pw, "--inplace") + $cppArgs
    & $cli @allArgs 2>&1 | Out-Null

    $ksFile = Get-ChildItem $tmpFolder -Filter "*.ks" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ksFile) {
        Ensure-Dir $outFolder
        Copy-Item $ksFile.FullName "$outFolder\$($ksFile.Name)"
        return "$outFolder\$($ksFile.Name)"
    }
    return $null
}

# C++ unwarp
function Cpp-UnwarpFile($ksFile, $outFile) {
    & $cli unwarp $ksFile -p $pw 2>&1 | Out-Null
    $dir = [System.IO.Path]::GetDirectoryName($ksFile)
    $restored = Get-ChildItem $dir -File | Where-Object { $_.Extension -ne ".ks" } | Select-Object -First 1
    if ($restored) {
        Copy-Item $restored.FullName $outFile -Force
        return $true
    }
    return $false
}

# ESLock: Python encrypt → file
function Py-EslockEnc($srcFile, $pyArgs, $outFile) {
    $tmpOut = "$outDir\py_eslock_out"
    Clean-Dir $tmpOut
    $allArgs = @($srcFile, $tmpOut, "-p", $pw) + $pyArgs
    & python $pyEslockEnc @allArgs 2>&1 | Out-Null
    $esFile = Get-ChildItem $tmpOut -Filter "*.eslock" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($esFile) {
        Copy-Item $esFile.FullName $outFile -Force
        return $true
    }
    return $false
}

# ESLock: Python decrypt → file
function Py-EslockDec($esFile, $outFolder) {
    Clean-Dir $outFolder
    $allArgs = @($esFile, $outFolder, "-p", $pw)
    & python $pyEslockDec @allArgs 2>&1 | Out-Null
    $restored = Get-ChildItem $outFolder -File -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($restored) { return $restored.FullName }
    return $null
}

# ESLock: C++ encrypt
function Cpp-EslockEnc($srcFile, $cppArgs, $outFolder) {
    $tmpFolder = "$outDir\cpp_eslock_in"
    Clean-Dir $tmpFolder
    Copy-Item $srcFile $tmpFolder
    $fileName = [System.IO.Path]::GetFileName($srcFile)
    $tmpFile = "$tmpFolder\$fileName"

    $allArgs = @("eslock", $tmpFile, "-p", $pw) + $cppArgs
    & $cli @allArgs 2>&1 | Out-Null

    $esFile = Get-ChildItem $tmpFolder -Filter "*.eslock" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($esFile) {
        Ensure-Dir $outFolder
        Copy-Item $esFile.FullName "$outFolder\$($esFile.Name)"
        return "$outFolder\$($esFile.Name)"
    }
    return $null
}

# ESLock: C++ decrypt
function Cpp-EslockDec($esFile, $outFolder) {
    $tmpFolder = "$outDir\cpp_eslock_dec"
    Clean-Dir $tmpFolder
    Copy-Item $esFile $tmpFolder
    $esName = [System.IO.Path]::GetFileName($esFile)
    $tmpFile = "$tmpFolder\$esName"

    & $cli unlock $tmpFile -p $pw 2>&1 | Out-Null

    $restored = Get-ChildItem $tmpFolder -File | Where-Object { $_.Extension -ne ".eslock" } | Select-Object -First 1
    if ($restored) {
        Ensure-Dir $outFolder
        Copy-Item $restored.FullName "$outFolder\$($restored.Name)"
        return "$outFolder\$($restored.Name)"
    }
    return $null
}

# ===== Test runner for KvhWarp interop =====

function Test-PyWarp-CppUnwarp($srcFile, $pyArgs, $label) {
    $h0 = Get-Hash $srcFile
    $warpOut = "$outDir\warp_stage"
    Clean-Dir $warpOut

    $ksFile = Py-WarpFile $srcFile $pyArgs $warpOut
    if (-not $ksFile) { Write-Result $label "no .ks from Python warp"; return }

    $decOut = "$outDir\dec_stage"
    Clean-Dir $decOut
    # Copy .ks to dec stage and unwarp with C++
    $ksName = [System.IO.Path]::GetFileName($ksFile)
    Copy-Item $ksFile "$decOut\$ksName"
    $ok = Cpp-UnwarpFile "$decOut\$ksName" "$decOut\restored"
    if (-not $ok) { Write-Result $label "C++ unwarp failed"; return }

    $h1 = Get-Hash "$decOut\restored"
    if ($h0 -eq $h1) { Write-Result $label "PASS" }
    else { Write-Result $label "hash mismatch" }
}

function Test-PyWarpInplace-CppUnwarp($srcFile, $pyArgs, $label) {
    $h0 = Get-Hash $srcFile
    $warpOut = "$outDir\warp_stage"
    Clean-Dir $warpOut

    $ksFile = Py-WarpFileInplace $srcFile $pyArgs $warpOut
    if (-not $ksFile) { Write-Result $label "no .ks from Python warp (inplace)"; return }

    $decOut = "$outDir\dec_stage"
    Clean-Dir $decOut
    $ksName = [System.IO.Path]::GetFileName($ksFile)
    Copy-Item $ksFile "$decOut\$ksName"
    $ok = Cpp-UnwarpFile "$decOut\$ksName" "$decOut\restored"
    if (-not $ok) { Write-Result $label "C++ unwarp failed"; return }

    $h1 = Get-Hash "$decOut\restored"
    if ($h0 -eq $h1) { Write-Result $label "PASS" }
    else { Write-Result $label "hash mismatch" }
}

function Test-CppWarp-PyUnwarp($srcFile, $cppArgs, $label) {
    $h0 = Get-Hash $srcFile
    $warpOut = "$outDir\warp_stage"
    Clean-Dir $warpOut

    $ksFile = Cpp-WarpFile $srcFile $cppArgs $warpOut
    if (-not $ksFile) { Write-Result $label "no .ks from C++ warp"; return }

    # Python unwarp-file works on single .ks file
    $decOut = "$outDir\dec_stage"
    Clean-Dir $decOut
    $ksName = [System.IO.Path]::GetFileName($ksFile)
    Copy-Item $ksFile "$decOut\$ksName"
    $ok = Py-UnwarpFile "$decOut\$ksName" "$decOut\restored"
    if (-not $ok) { Write-Result $label "Python unwarp failed"; return }

    $h1 = Get-Hash "$decOut\restored"
    if ($h0 -eq $h1) { Write-Result $label "PASS" }
    else { Write-Result $label "hash mismatch" }
}

function Test-CppWarpInplace-PyUnwarp($srcFile, $cppArgs, $label) {
    $h0 = Get-Hash $srcFile
    $warpOut = "$outDir\warp_stage"
    Clean-Dir $warpOut

    $ksFile = Cpp-WarpFileInplace $srcFile $cppArgs $warpOut
    if (-not $ksFile) { Write-Result $label "no .ks from C++ warp (inplace)"; return }

    $decOut = "$outDir\dec_stage"
    Clean-Dir $decOut
    $ksName = [System.IO.Path]::GetFileName($ksFile)
    Copy-Item $ksFile "$decOut\$ksName"
    $ok = Py-UnwarpFile "$decOut\$ksName" "$decOut\restored"
    if (-not $ok) { Write-Result $label "Python unwarp failed"; return }

    $h1 = Get-Hash "$decOut\restored"
    if ($h0 -eq $h1) { Write-Result $label "PASS" }
    else { Write-Result $label "hash mismatch" }
}

# ===== Test runner for ESLock interop =====

function Test-PyEslock-CppUnlock($srcFile, $pyArgs, $label) {
    $h0 = Get-Hash $srcFile
    $esFile = "$outDir\eslock_stage\encrypted.eslock"
    Ensure-Dir "$outDir\eslock_stage"
    $ok = Py-EslockEnc $srcFile $pyArgs $esFile
    if (-not $ok) { Write-Result $label "Python eslock encrypt failed"; return }

    $decOut = "$outDir\eslock_dec"
    $restored = Cpp-EslockDec $esFile $decOut
    if (-not $restored) { Write-Result $label "C++ unlock failed"; return }

    $h1 = Get-Hash $restored
    if ($h0 -eq $h1) { Write-Result $label "PASS" }
    else { Write-Result $label "hash mismatch" }
}

function Test-CppEslock-PyUnlock($srcFile, $cppArgs, $label) {
    $h0 = Get-Hash $srcFile
    $esOut = "$outDir\eslock_stage"
    Clean-Dir $esOut

    $esFile = Cpp-EslockEnc $srcFile $cppArgs $esOut
    if (-not $esFile) { Write-Result $label "C++ eslock encrypt failed"; return }

    $decOut = "$outDir\eslock_dec"
    $restored = Py-EslockDec $esFile $decOut
    if (-not $restored) { Write-Result $label "Python decrypt failed"; return }

    $h1 = Get-Hash $restored
    if ($h0 -eq $h1) { Write-Result $label "PASS" }
    else { Write-Result $label "hash mismatch" }
}

# ===== Prerequisites =====

Write-Host "=== KWarp Cross-Tool Compatibility Tests ===" -ForegroundColor Cyan
Write-Host ""

# Check tools exist
if (-not (Test-Path $cli)) { Write-Host "ERROR: KWarp-cli.exe not found at $cli" -ForegroundColor Red; exit 1 }
if (-not (Test-Path $pyWarp)) { Write-Host "ERROR: KvhWarp.py not found at $pyWarp" -ForegroundColor Red; exit 1 }
if (-not (Test-Path $pyEslockEnc)) { Write-Host "ERROR: KvhEslock_encryptor.py not found" -ForegroundColor Red; exit 1 }
if (-not (Test-Path $pyEslockDec)) { Write-Host "ERROR: KvhEslock_decryptor.py not found" -ForegroundColor Red; exit 1 }

# Check python
try { python --version 2>&1 | Out-Null } catch {
    Write-Host "ERROR: python not found in PATH" -ForegroundColor Red; exit 1
}

# Ensure test fixtures
$smallFile = "$testDir\small.txt"
$mediumFile = "$testDir\medium.bin"
$largeFile = "$testDir\large.bin"
$compFile = "$testDir\compressible.txt"
$exact1024 = "$testDir\exact1024.bin"

if (-not (Test-Path $smallFile)) {
    "Hello World! This is a small test file for KWarp cross-tool testing. " * 2 | Set-Content $smallFile
}
if (-not (Test-Path $mediumFile)) {
    $bytes = [byte[]]::new(10240)
    [System.Random]::new(42).NextBytes($bytes)
    [System.IO.File]::WriteAllBytes($mediumFile, $bytes)
}
if (-not (Test-Path $largeFile)) {
    $bytes = [byte[]]::new(2097152)
    [System.Random]::new(99).NextBytes($bytes)
    [System.IO.File]::WriteAllBytes($largeFile, $bytes)
}
if (-not (Test-Path $compFile)) {
    ("This is highly compressible text content. " * 500) | Set-Content $compFile
}
if (-not (Test-Path $exact1024)) {
    $bytes = [byte[]]::new(1024)
    [System.Random]::new(7).NextBytes($bytes)
    [System.IO.File]::WriteAllBytes($exact1024, $bytes)
}

# Clean output
Clean-Dir $outDir

Write-Host "Test fixtures ready. Starting tests..."
Write-Host ""

# ===== Phase 2: KvhWarp Interop =====

Write-Host "--- Group A: Python warp -> C++ unwarp ---"
Test-PyWarp-CppUnwarp $smallFile @("--sha256") "A1 SHA256 default (small)"
Test-PyWarp-CppUnwarp $largeFile @("--sha256") "A2 SHA256 default (large)"
Test-PyWarp-CppUnwarp $smallFile @() "A3 Scrypt default (small)"
Test-PyWarp-CppUnwarp $compFile @("--sha256","--compress","all") "A4 Compress all (text)"
Test-PyWarp-CppUnwarp $mediumFile @("--sha256","--compress","auto") "A5 Compress auto (binary)"
Test-PyWarp-CppUnwarp $smallFile @("--sha256","--enhance") "A6 Enhanced (small)"
Test-PyWarp-CppUnwarp $mediumFile @("--sha256","--tail") "A7 Tail encrypt (medium)"
Test-PyWarp-CppUnwarp $largeFile @("--sha256","--compress","all","--enhance","--tail") "A8 All features (large)"
Test-PyWarpInplace-CppUnwarp $mediumFile @("--sha256","--obfuscate-body") "A9 Obfuscate body (inplace)"

Write-Host ""
Write-Host "--- Group B: C++ warp -> Python unwarp ---"
Test-CppWarp-PyUnwarp $smallFile @("--kdf","sha256") "B1 SHA256 default (small)"
Test-CppWarp-PyUnwarp $largeFile @("--kdf","sha256") "B2 SHA256 default (large)"
Test-CppWarp-PyUnwarp $smallFile @("--kdf","scrypt") "B3 Scrypt default (small)"
Test-CppWarp-PyUnwarp $compFile @("--kdf","sha256","--compress","all") "B4 Compress all (text)"
Test-CppWarp-PyUnwarp $mediumFile @("--kdf","sha256","--compress","auto") "B5 Compress auto (binary)"
Test-CppWarp-PyUnwarp $smallFile @("--kdf","sha256","--enhanced") "B6 Enhanced (small)"
Test-CppWarp-PyUnwarp $mediumFile @("--kdf","sha256","--encrypt-tail") "B7 Tail encrypt (medium)"
Test-CppWarp-PyUnwarp $largeFile @("--kdf","sha256","--compress","all","--enhanced","--encrypt-tail") "B8 All features (large)"
Test-CppWarpInplace-PyUnwarp $mediumFile @("--kdf","sha256","--obfuscate") "B9 Obfuscate body (inplace)"

# ===== Phase 3: ESLock Interop =====

Write-Host ""
Write-Host "--- Group C: Python eslock -> C++ unlock ---"
Test-PyEslock-CppUnlock $smallFile @("--block-size","1024") "C1 Partial 1024 (small)"
Test-PyEslock-CppUnlock $largeFile @("--block-size","4096") "C2 Partial 4096 (large)"
Test-PyEslock-CppUnlock $smallFile @("--full") "C3 Full mode (small)"
Test-PyEslock-CppUnlock $mediumFile @("--block-size","1024") "C4 Partial default (medium)"

Write-Host ""
Write-Host "--- Group D: C++ eslock -> Python decrypt ---"
Test-CppEslock-PyUnlock $smallFile @("--size","1024") "D1 Partial 1024 (small)"
Test-CppEslock-PyUnlock $largeFile @("--size","4096") "D2 Partial 4096 (large)"
Test-CppEslock-PyUnlock $exact1024 @("--size","1024") "D3 Boundary file (1024B)"
Test-CppEslock-PyUnlock $mediumFile @("--size","1024") "D4 Partial default (medium)"

# ===== Phase 4: Edge Cases =====

Write-Host ""
Write-Host "--- Edge Cases ---"

# Empty file
$emptyFile = "$outDir\empty.bin"
[System.IO.File]::WriteAllBytes($emptyFile, [byte[]]::new(0))
Test-CppWarp-PyUnwarp $emptyFile @("--kdf","sha256") "E1 Empty file (C++->Py)"
Test-PyWarp-CppUnwarp $emptyFile @("--sha256") "E2 Empty file (Py->C++)"

# Exact 1024 boundary
Test-CppWarp-PyUnwarp $exact1024 @("--kdf","sha256") "E3 Exact 1024B (C++->Py)"
Test-PyWarp-CppUnwarp $exact1024 @("--sha256") "E4 Exact 1024B (Py->C++)"

# Wrong password (C++ warp, Python unwarp with wrong pw)
Write-Host ""
Write-Host "--- Wrong Password Tests ---"
$warpOut = "$outDir\wrongpw_stage"
Clean-Dir $warpOut
$ksFile = Cpp-WarpFile $smallFile @("--kdf","sha256") $warpOut
if ($ksFile) {
    $decOut = "$outDir\wrongpw_dec"
    Clean-Dir $decOut
    $ksName = [System.IO.Path]::GetFileName($ksFile)
    Copy-Item $ksFile "$decOut\$ksName"
    $result = & python $pyWarp "unwarp-file" "$decOut\$ksName" -p "WrongPassword!" 2>&1
    $restored = Get-ChildItem $decOut -File | Where-Object { $_.Extension -ne ".ks" }
    if (-not $restored) { Write-Result "F1 Wrong pw rejected (C++->Py)" "PASS" }
    else { Write-Result "F1 Wrong pw rejected (C++->Py)" "file was created (should not be)" }
}

# Python warp, C++ unwarp with wrong pw
$warpOut = "$outDir\wrongpw2_stage"
Clean-Dir $warpOut
$ksFile = Py-WarpFile $smallFile @("--sha256") $warpOut
if ($ksFile) {
    $decOut = "$outDir\wrongpw2_dec"
    Clean-Dir $decOut
    $ksName = [System.IO.Path]::GetFileName($ksFile)
    Copy-Item $ksFile "$decOut\$ksName"
    # Override password for this test
    & $cli unwarp "$decOut\$ksName" -p "WrongPassword!" 2>&1 | Out-Null
    $restored = Get-ChildItem $decOut -File | Where-Object { $_.Extension -ne ".ks" }
    if (-not $restored) { Write-Result "F2 Wrong pw rejected (Py->C++)" "PASS" }
    else { Write-Result "F2 Wrong pw rejected (Py->C++)" "file was created (should not be)" }
}

# ===== Summary =====

Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  PASS: $($script:pass)  FAIL: $($script:fail)  SKIP: $($script:skip)" -ForegroundColor $(if($script:fail -gt 0){"Red"}else{"Green"})
Write-Host "============================================" -ForegroundColor Cyan

# Cleanup
if ($script:fail -eq 0) {
    Remove-Item $outDir -Recurse -Force -ErrorAction SilentlyContinue
}

exit $script:fail
