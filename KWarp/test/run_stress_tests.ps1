# run_stress_tests.ps1 -- Comprehensive stress/fuzz tests for KWarp interop
# Tests C++ -> Python, Python -> C++, C++ -> C++ with varied settings
# Designed to complete within ~30 minutes
#
# Usage: .\test\run_stress_tests.ps1

$ErrorActionPreference = "Continue"
$startTime = Get-Date

# ===== Paths =====
$testDir   = "e:\Git\GitHub\Kindway\KVH\KWarp\test"
$outDir    = "$testDir\out_stress"
$cli       = "e:\Git\GitHub\Kindway\KVH\KWarp\KWarp-cli.exe"
$pyWarp    = "e:\Git\repository\KvhWarp\KvhWarp.py"

# ===== Counters =====
$script:pass = 0
$script:fail = 0
$script:skip = 0
$script:total = 0

# ===== Helpers =====

function Write-Result($label, $result) {
    $script:total++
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

# Generate a file with specific size and content pattern
function Make-TestFile($path, $size, [string]$pattern = "random") {
    $dir = [System.IO.Path]::GetDirectoryName($path)
    Ensure-Dir $dir
    switch ($pattern) {
        "random" {
            $bytes = New-Object byte[] $size
            $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
            $rng.GetBytes($bytes)
            [System.IO.File]::WriteAllBytes($path, $bytes)
        }
        "zeros" {
            $bytes = New-Object byte[] $size
            [System.IO.File]::WriteAllBytes($path, $bytes)
        }
        "ones" {
            $bytes = New-Object byte[] $size
            for ($i = 0; $i -lt $size; $i++) { $bytes[$i] = 0xFF }
            [System.IO.File]::WriteAllBytes($path, $bytes)
        }
        "text" {
            $line = "The quick brown fox jumps over the lazy dog. 0123456789`n"
            $sb = [System.Text.StringBuilder]::new($size + 100)
            while ($sb.Length -lt $size) { [void]$sb.Append($line) }
            $content = $sb.ToString().Substring(0, $size)
            [System.IO.File]::WriteAllText($path, $content, [System.Text.Encoding]::UTF8)
        }
        "repeating" {
            $block = [byte[]](0..255)
            $bytes = New-Object byte[] $size
            for ($i = 0; $i -lt $size; $i++) { $bytes[$i] = $block[$i % 256] }
            [System.IO.File]::WriteAllBytes($path, $bytes)
        }
    }
}

# ===== Warp/Unwarp with custom password =====

function Cpp-Warp($srcFile, $password, $cppArgs) {
    $tmpFolder = "$outDir\_cpp_work"
    Clean-Dir $tmpFolder
    Copy-Item $srcFile $tmpFolder
    $fileName = [System.IO.Path]::GetFileName($srcFile)
    $tmpFile = "$tmpFolder\$fileName"
    $allArgs = @("warp", $tmpFile, "-p", $password) + $cppArgs
    & $cli @allArgs 2>&1 | Out-Null
    $ksFile = Get-ChildItem $tmpFolder -Filter "*.ks" -ErrorAction SilentlyContinue |
              Where-Object { $_.Name -ne $fileName } | Select-Object -First 1
    if ($ksFile) { return $ksFile.FullName }
    # In-place mode: .ks replaces original
    $ksFile = Get-ChildItem $tmpFolder -Filter "*.ks" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ksFile) { return $ksFile.FullName }
    return $null
}

function Cpp-Unwarp($ksFile, $password) {
    $tmpFolder = "$outDir\_cpp_unwarp"
    Clean-Dir $tmpFolder
    Copy-Item $ksFile $tmpFolder
    $ksName = [System.IO.Path]::GetFileName($ksFile)
    $tmpKs = "$tmpFolder\$ksName"
    & $cli unwarp $tmpKs -p $password 2>&1 | Out-Null
    $restored = Get-ChildItem $tmpFolder -File | Where-Object { $_.Extension -ne ".ks" } | Select-Object -First 1
    if ($restored) { return $restored.FullName }
    return $null
}

function Py-Warp($srcFile, $password, $pyArgs) {
    $tmpFolder = "$outDir\_py_work"
    Clean-Dir $tmpFolder
    Copy-Item $srcFile $tmpFolder
    $allArgs = @("warp", $tmpFolder, "-p", $password, "--copy") + $pyArgs
    & python $pyWarp @allArgs 2>&1 | Out-Null
    $warpedDir = "$tmpFolder\warped"
    if (-not (Test-Path $warpedDir)) { $warpedDir = $tmpFolder }
    $ksFile = Get-ChildItem $warpedDir -Filter "*.ks" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ksFile) { return $ksFile.FullName }
    return $null
}

function Py-WarpInplace($srcFile, $password, $pyArgs) {
    $tmpFolder = "$outDir\_py_work_ip"
    Clean-Dir $tmpFolder
    Copy-Item $srcFile $tmpFolder
    $allArgs = @("warp", $tmpFolder, "-p", $password) + $pyArgs
    & python $pyWarp @allArgs 2>&1 | Out-Null
    $ksFile = Get-ChildItem $tmpFolder -Filter "*.ks" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ksFile) { return $ksFile.FullName }
    return $null
}

function Py-Unwarp($ksFile, $password) {
    $tmpFolder = "$outDir\_py_unwarp"
    Clean-Dir $tmpFolder
    Copy-Item $ksFile $tmpFolder
    $ksName = [System.IO.Path]::GetFileName($ksFile)
    $tmpKs = "$tmpFolder\$ksName"
    $result = & python $pyWarp "unwarp-file" $tmpKs -p $password 2>&1
    $restored = Get-ChildItem $tmpFolder -File | Where-Object { $_.Extension -ne ".ks" } | Select-Object -First 1
    if ($restored) { return $restored.FullName }
    return $null
}

# Run a full round-trip test: warp with tool A, unwarp with tool B, compare hash
function Test-RoundTrip($label, $srcFile, $password, $warpTool, $warpArgs, $unwarpTool) {
    $srcHash = Get-Hash $srcFile
    if (-not $srcHash) { Write-Result $label "source file missing"; return }

    # Warp
    $ksFile = $null
    switch ($warpTool) {
        "cpp"       { $ksFile = Cpp-Warp $srcFile $password $warpArgs }
        "cpp-ip"    { 
            $tmpFolder = "$outDir\_cpp_work"
            Clean-Dir $tmpFolder
            Copy-Item $srcFile $tmpFolder
            $fileName = [System.IO.Path]::GetFileName($srcFile)
            $tmpFile = "$tmpFolder\$fileName"
            $allArgs = @("warp", $tmpFile, "-p", $password, "--inplace") + $warpArgs
            & $cli @allArgs 2>&1 | Out-Null
            $ksFile = Get-ChildItem $tmpFolder -Filter "*.ks" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($ksFile) { $ksFile = $ksFile.FullName }
        }
        "py"        { $ksFile = Py-Warp $srcFile $password $pyArgs }
        "py-ip"     { $ksFile = Py-WarpInplace $srcFile $password $pyArgs }
    }

    if (-not $ksFile) { Write-Result $label "warp failed (no .ks)"; return }

    # Unwarp
    $restored = $null
    switch ($unwarpTool) {
        "cpp" { $restored = Cpp-Unwarp $ksFile $password }
        "py"  { $restored = Py-Unwarp $ksFile $password }
    }

    if (-not $restored) { Write-Result $label "unwarp failed (no output)"; return }

    $resHash = Get-Hash $restored
    if ($srcHash -eq $resHash) {
        Write-Result $label "PASS"
    } else {
        Write-Result $label "hash mismatch"
    }
}

# ===== Setup =====
Write-Host "=== KWarp Comprehensive Stress Tests ===" -ForegroundColor Cyan
Write-Host ""
Clean-Dir $outDir

# ===== Generate Test Files =====
Write-Host "Generating test files..." -ForegroundColor Yellow
$fixtureDir = "$outDir\fixtures"
Ensure-Dir $fixtureDir

# Boundary sizes
$sizes = @{
    "1B"        = 1
    "2B"        = 2
    "15B"       = 15
    "16B"       = 16       # AES block boundary
    "17B"       = 17
    "255B"      = 255
    "256B"      = 256
    "1023B"     = 1023
    "1024B"     = 1024     # Encrypt boundary
    "1025B"     = 1025
    "4095B"     = 4095
    "4096B"     = 4096     # Page boundary
    "4097B"     = 4097
    "8192B"     = 8192
    "65535B"    = 65535
    "65536B"    = 65536    # 64KB boundary
    "100KB"     = 102400
    "1MB"       = 1048576
    "5MB"       = 5242880
    "10MB"      = 10485760
}

foreach ($entry in $sizes.GetEnumerator()) {
    Make-TestFile "$fixtureDir\rand_$($entry.Key).bin" $entry.Value "random"
}

# Special content patterns
Make-TestFile "$fixtureDir\zeros_4KB.bin" 4096 "zeros"
Make-TestFile "$fixtureDir\ones_4KB.bin" 4096 "ones"
Make-TestFile "$fixtureDir\text_50KB.txt" 51200 "text"
Make-TestFile "$fixtureDir\repeating_8KB.bin" 8192 "repeating"
Make-TestFile "$fixtureDir\text_1MB.txt" 1048576 "text"

Write-Host "Test files ready.`n" -ForegroundColor Yellow

# ===== Passwords with special characters =====
$passwords = @(
    "simple"
    "P@ssw0rd!"
    "hello world"                    # space
    'he said "hi"'                   # double quotes
    "tab`there"                      # tab character
    "unicod3_ñoño"                   # non-ASCII
    "中文密码测试"                    # CJK characters
    "emoji🔐key🗝️pass"              # emoji
    '!@#$%^&*()_+-=[]{}|;:,.<>?/'   # all special chars
    "a"                              # single char
    ("A" * 128)                      # very long password (128 chars)
    ("x" * 256)                      # extreme length password
    "pass`nwith`nnewlines"           # embedded newlines
    " leadingSpace"                  # leading space
    "trailingSpace "                 # trailing space
    "  "                             # only spaces
)

# ===== C++ option combinations =====
$cppOptions = @(
    ,@("--kdf", "sha256")
    ,@("--kdf", "scrypt")
    ,@("--compress", "all")
    ,@("--compress", "auto")
    ,@("--encrypt-tail")
    ,@("--encrypt-tail", "--compress", "all")
    ,@("--kdf", "sha256", "--compress", "all")
    ,@("--kdf", "sha256", "--encrypt-tail")
    ,@("--kdf", "scrypt", "--compress", "all", "--encrypt-tail")
    ,@("--kdf", "sha256", "--compress", "all", "--encrypt-tail")
)

# ===== Python option combinations =====
$pyOptions = @(
    ,@("--sha256")
    ,@("--sha256")                   # duplicate sha256 (scrypt too slow for mass test)
    ,@("--compress", "all")
    ,@("--compress", "auto")
    ,@("--tail")
    ,@("--tail", "--compress", "all")
    ,@("--sha256", "--compress", "all")
    ,@("--sha256", "--tail")
    ,@("--compress", "all", "--tail")
    ,@("--sha256", "--compress", "all", "--tail")
)

# =============================================
# GROUP 1: Boundary File Sizes (C++ -> Python)
# =============================================
Write-Host "--- Group 1: Boundary sizes (C++ -> Python) ---" -ForegroundColor Cyan

$boundarySizes = @("1B", "2B", "15B", "16B", "17B", "255B", "256B",
                   "1023B", "1024B", "1025B", "4095B", "4096B", "4097B")

foreach ($sz in $boundarySizes) {
    $f = "$fixtureDir\rand_$sz.bin"
    Test-RoundTrip "1-CP $sz sha256" $f "TestPass!" "cpp" @("--kdf","sha256") "py"
}

# =============================================
# GROUP 2: Boundary File Sizes (Python -> C++)
# =============================================
Write-Host "`n--- Group 2: Boundary sizes (Python -> C++) ---" -ForegroundColor Cyan

foreach ($sz in $boundarySizes) {
    $f = "$fixtureDir\rand_$sz.bin"
    $srcHash = Get-Hash $f
    $ksFile = Py-Warp $f "TestPass!" @("--sha256")
    if (-not $ksFile) { Write-Result "2-PC $sz sha256" "warp failed"; continue }
    $restored = Cpp-Unwarp $ksFile "TestPass!"
    if (-not $restored) { Write-Result "2-PC $sz sha256" "unwarp failed"; continue }
    $resHash = Get-Hash $restored
    if ($srcHash -eq $resHash) { Write-Result "2-PC $sz sha256" "PASS" }
    else { Write-Result "2-PC $sz sha256" "hash mismatch" }
}

# =============================================
# GROUP 3: Boundary File Sizes (C++ -> C++)
# =============================================
Write-Host "`n--- Group 3: Boundary sizes (C++ -> C++) ---" -ForegroundColor Cyan

foreach ($sz in $boundarySizes) {
    $f = "$fixtureDir\rand_$sz.bin"
    Test-RoundTrip "3-CC $sz sha256" $f "TestPass!" "cpp" @("--kdf","sha256") "cpp"
}

# =============================================
# GROUP 4: Special Passwords (C++ -> Python)
# =============================================
Write-Host "`n--- Group 4: Special passwords (C++ -> Python) ---" -ForegroundColor Cyan

$pwIdx = 0
foreach ($pw in $passwords) {
    $pwIdx++
    $label = "4-CP pw#$pwIdx"
    $f = "$fixtureDir\rand_4096B.bin"
    $srcHash = Get-Hash $f

    $ksFile = Cpp-Warp $f $pw @("--kdf", "sha256")
    if (-not $ksFile) { Write-Result $label "warp failed"; continue }
    $restored = Py-Unwarp $ksFile $pw
    if (-not $restored) { Write-Result $label "unwarp failed"; continue }
    $resHash = Get-Hash $restored
    if ($srcHash -eq $resHash) { Write-Result $label "PASS" }
    else { Write-Result $label "hash mismatch" }
}

# =============================================
# GROUP 5: Special Passwords (Python -> C++)
# =============================================
Write-Host "`n--- Group 5: Special passwords (Python -> C++) ---" -ForegroundColor Cyan

$pwIdx = 0
foreach ($pw in $passwords) {
    $pwIdx++
    $label = "5-PC pw#$pwIdx"
    $f = "$fixtureDir\rand_4096B.bin"
    $srcHash = Get-Hash $f

    $ksFile = Py-Warp $f $pw @("--sha256")
    if (-not $ksFile) { Write-Result $label "warp failed"; continue }
    $restored = Cpp-Unwarp $ksFile $pw
    if (-not $restored) { Write-Result $label "unwarp failed"; continue }
    $resHash = Get-Hash $restored
    if ($srcHash -eq $resHash) { Write-Result $label "PASS" }
    else { Write-Result $label "hash mismatch" }
}

# =============================================
# GROUP 6: Special Passwords (C++ -> C++)
# =============================================
Write-Host "`n--- Group 6: Special passwords (C++ -> C++) ---" -ForegroundColor Cyan

$pwIdx = 0
foreach ($pw in $passwords) {
    $pwIdx++
    $label = "6-CC pw#$pwIdx"
    $f = "$fixtureDir\rand_4096B.bin"
    $srcHash = Get-Hash $f

    $ksFile = Cpp-Warp $f $pw @("--kdf", "sha256")
    if (-not $ksFile) { Write-Result $label "warp failed"; continue }
    $restored = Cpp-Unwarp $ksFile $pw
    if (-not $restored) { Write-Result $label "unwarp failed"; continue }
    $resHash = Get-Hash $restored
    if ($srcHash -eq $resHash) { Write-Result $label "PASS" }
    else { Write-Result $label "hash mismatch" }
}

# =============================================
# GROUP 7: Option Combos (C++ -> Python)
# =============================================
Write-Host "`n--- Group 7: Option combos (C++ -> Python) ---" -ForegroundColor Cyan

$optIdx = 0
$testFiles = @("rand_1024B.bin", "rand_4096B.bin", "text_50KB.txt", "rand_100KB.bin")
foreach ($opts in $cppOptions) {
    $optIdx++
    foreach ($tf in $testFiles) {
        $f = "$fixtureDir\$tf"
        if (-not (Test-Path $f)) { continue }
        $label = "7-CP opt$optIdx $tf"
        Test-RoundTrip $label $f "SecureP@ss99" "cpp" $opts "py"
    }
}

# =============================================
# GROUP 8: Option Combos (Python -> C++)
# =============================================
Write-Host "`n--- Group 8: Option combos (Python -> C++) ---" -ForegroundColor Cyan

$optIdx = 0
$testFiles2 = @("rand_1024B.bin", "rand_4096B.bin", "text_50KB.txt", "rand_100KB.bin")
foreach ($opts in $pyOptions) {
    $optIdx++
    foreach ($tf in $testFiles2) {
        $f = "$fixtureDir\$tf"
        if (-not (Test-Path $f)) { continue }
        $label = "8-PC opt$optIdx $tf"
        $srcHash = Get-Hash $f
        $ksFile = Py-Warp $f "SecureP@ss99" $opts
        if (-not $ksFile) { Write-Result $label "warp failed"; continue }
        $restored = Cpp-Unwarp $ksFile "SecureP@ss99"
        if (-not $restored) { Write-Result $label "unwarp failed"; continue }
        $resHash = Get-Hash $restored
        if ($srcHash -eq $resHash) { Write-Result $label "PASS" }
        else { Write-Result $label "hash mismatch" }
    }
}

# =============================================
# GROUP 9: Option Combos (C++ -> C++)
# =============================================
Write-Host "`n--- Group 9: Option combos (C++ -> C++) ---" -ForegroundColor Cyan

$optIdx = 0
foreach ($opts in $cppOptions) {
    $optIdx++
    foreach ($tf in $testFiles) {
        $f = "$fixtureDir\$tf"
        if (-not (Test-Path $f)) { continue }
        $label = "9-CC opt$optIdx $tf"
        Test-RoundTrip $label $f "SecureP@ss99" "cpp" $opts "cpp"
    }
}

# =============================================
# GROUP 10: Large Files (C++ <-> Python)
# =============================================
Write-Host "`n--- Group 10: Large files ---" -ForegroundColor Cyan

$largeSizes = @("1MB", "5MB", "10MB")
foreach ($sz in $largeSizes) {
    $f = "$fixtureDir\rand_$sz.bin"
    Test-RoundTrip "10-CP $sz sha256" $f "BigFile#123" "cpp" @("--kdf","sha256") "py"
    Test-RoundTrip "10-CC $sz sha256" $f "BigFile#123" "cpp" @("--kdf","sha256") "cpp"

    $srcHash = Get-Hash $f
    $ksFile = Py-Warp $f "BigFile#123" @("--sha256")
    if ($ksFile) {
        $restored = Cpp-Unwarp $ksFile "BigFile#123"
        if ($restored -and (Get-Hash $restored) -eq $srcHash) { Write-Result "10-PC $sz sha256" "PASS" }
        else { Write-Result "10-PC $sz sha256" "unwarp failed or mismatch" }
    } else { Write-Result "10-PC $sz sha256" "warp failed" }
}

# Large + compress
foreach ($sz in @("1MB", "5MB")) {
    $f = "$fixtureDir\text_1MB.txt"
    if ($sz -eq "5MB") { $f = "$fixtureDir\rand_$sz.bin" }
    Test-RoundTrip "10-CP ${sz}+comp" $f "BigFile#123" "cpp" @("--kdf","sha256","--compress","all") "py"
    Test-RoundTrip "10-CC ${sz}+comp" $f "BigFile#123" "cpp" @("--kdf","sha256","--compress","all") "cpp"
}

# Large + tail
Test-RoundTrip "10-CP 1MB+tail" "$fixtureDir\rand_1MB.bin" "BigFile#123" "cpp" @("--kdf","sha256","--encrypt-tail") "py"
Test-RoundTrip "10-CC 1MB+tail" "$fixtureDir\rand_1MB.bin" "BigFile#123" "cpp" @("--kdf","sha256","--encrypt-tail") "cpp"

# =============================================
# GROUP 11: In-place Mode (C++ -> Python)
# =============================================
Write-Host "`n--- Group 11: In-place mode (C++ -> Python) ---" -ForegroundColor Cyan

$ipFiles = @("rand_1024B.bin", "rand_4096B.bin", "rand_65536B.bin", "text_50KB.txt", "rand_1MB.bin")
foreach ($tf in $ipFiles) {
    $f = "$fixtureDir\$tf"
    if (-not (Test-Path $f)) { continue }
    $srcHash = Get-Hash $f

    # C++ inplace warp
    $tmpFolder = "$outDir\_cpp_work"
    Clean-Dir $tmpFolder
    Copy-Item $f $tmpFolder
    $fileName = [System.IO.Path]::GetFileName($f)
    $tmpFile = "$tmpFolder\$fileName"
    & $cli warp $tmpFile -p "InPlace!99" --inplace --kdf sha256 2>&1 | Out-Null
    $ksFile = Get-ChildItem $tmpFolder -Filter "*.ks" -ErrorAction SilentlyContinue | Select-Object -First 1

    if (-not $ksFile) { Write-Result "11-CP ip $tf" "warp failed"; continue }
    $restored = Py-Unwarp $ksFile.FullName "InPlace!99"
    if (-not $restored) { Write-Result "11-CP ip $tf" "unwarp failed"; continue }
    $resHash = Get-Hash $restored
    if ($srcHash -eq $resHash) { Write-Result "11-CP ip $tf" "PASS" }
    else { Write-Result "11-CP ip $tf" "hash mismatch" }
}

# =============================================
# GROUP 12: In-place + Obfuscate (C++ -> Python)
# =============================================
Write-Host "`n--- Group 12: In-place + Obfuscate (C++ -> Python) ---" -ForegroundColor Cyan

foreach ($tf in $ipFiles) {
    $f = "$fixtureDir\$tf"
    if (-not (Test-Path $f)) { continue }
    $srcHash = Get-Hash $f

    $tmpFolder = "$outDir\_cpp_work"
    Clean-Dir $tmpFolder
    Copy-Item $f $tmpFolder
    $fileName = [System.IO.Path]::GetFileName($f)
    $tmpFile = "$tmpFolder\$fileName"
    & $cli warp $tmpFile -p "Obfusc@te#1" --inplace --obfuscate --kdf sha256 2>&1 | Out-Null
    $ksFile = Get-ChildItem $tmpFolder -Filter "*.ks" -ErrorAction SilentlyContinue | Select-Object -First 1

    if (-not $ksFile) { Write-Result "12-CP obf $tf" "warp failed"; continue }
    $restored = Py-Unwarp $ksFile.FullName "Obfusc@te#1"
    if (-not $restored) { Write-Result "12-CP obf $tf" "unwarp failed"; continue }
    $resHash = Get-Hash $restored
    if ($srcHash -eq $resHash) { Write-Result "12-CP obf $tf" "PASS" }
    else { Write-Result "12-CP obf $tf" "hash mismatch" }
}

# =============================================
# GROUP 13: In-place + Obfuscate (C++ -> C++)
# =============================================
Write-Host "`n--- Group 13: In-place + Obfuscate (C++ -> C++) ---" -ForegroundColor Cyan

foreach ($tf in $ipFiles) {
    $f = "$fixtureDir\$tf"
    if (-not (Test-Path $f)) { continue }
    $srcHash = Get-Hash $f

    $tmpFolder = "$outDir\_cpp_work"
    Clean-Dir $tmpFolder
    Copy-Item $f $tmpFolder
    $fileName = [System.IO.Path]::GetFileName($f)
    $tmpFile = "$tmpFolder\$fileName"
    & $cli warp $tmpFile -p "Obfusc@te#1" --inplace --obfuscate --kdf sha256 2>&1 | Out-Null
    $ksFile = Get-ChildItem $tmpFolder -Filter "*.ks" -ErrorAction SilentlyContinue | Select-Object -First 1

    if (-not $ksFile) { Write-Result "13-CC obf $tf" "warp failed"; continue }
    $restored = Cpp-Unwarp $ksFile.FullName "Obfusc@te#1"
    if (-not $restored) { Write-Result "13-CC obf $tf" "unwarp failed"; continue }
    $resHash = Get-Hash $restored
    if ($srcHash -eq $resHash) { Write-Result "13-CC obf $tf" "PASS" }
    else { Write-Result "13-CC obf $tf" "hash mismatch" }
}

# =============================================
# GROUP 14: Python In-place Obfuscate -> C++ unwarp
# =============================================
Write-Host "`n--- Group 14: Python obfuscate inplace -> C++ unwarp ---" -ForegroundColor Cyan

foreach ($tf in $ipFiles) {
    $f = "$fixtureDir\$tf"
    if (-not (Test-Path $f)) { continue }
    $srcHash = Get-Hash $f

    $ksFile = Py-WarpInplace $f "Obfusc@te#1" @("--sha256", "--obfuscate-body")
    if (-not $ksFile) { Write-Result "14-PC obf $tf" "warp failed"; continue }
    $restored = Cpp-Unwarp $ksFile "Obfusc@te#1"
    if (-not $restored) { Write-Result "14-PC obf $tf" "unwarp failed"; continue }
    $resHash = Get-Hash $restored
    if ($srcHash -eq $resHash) { Write-Result "14-PC obf $tf" "PASS" }
    else { Write-Result "14-PC obf $tf" "hash mismatch" }
}

# =============================================
# GROUP 15: Content Patterns (C++ <-> Python)
# =============================================
Write-Host "`n--- Group 15: Content patterns ---" -ForegroundColor Cyan

$contentFiles = @("zeros_4KB.bin", "ones_4KB.bin", "text_50KB.txt", "repeating_8KB.bin")
foreach ($cf in $contentFiles) {
    $f = "$fixtureDir\$cf"
    if (-not (Test-Path $f)) { continue }
    Test-RoundTrip "15-CP $cf" $f "ContentTest!" "cpp" @("--kdf","sha256") "py"
    Test-RoundTrip "15-CC $cf" $f "ContentTest!" "cpp" @("--kdf","sha256") "cpp"
    
    $srcHash = Get-Hash $f
    $ksFile = Py-Warp $f "ContentTest!" @("--sha256")
    if ($ksFile) {
        $restored = Cpp-Unwarp $ksFile "ContentTest!"
        if ($restored -and (Get-Hash $restored) -eq $srcHash) { Write-Result "15-PC $cf" "PASS" }
        else { Write-Result "15-PC $cf" "unwarp failed or mismatch" }
    } else { Write-Result "15-PC $cf" "warp failed" }
}

# =============================================
# GROUP 16: Scrypt KDF (slower, select subset)
# =============================================
Write-Host "`n--- Group 16: Scrypt KDF round-trips ---" -ForegroundColor Cyan

$scryptFiles = @("rand_1024B.bin", "rand_4096B.bin", "text_50KB.txt")
foreach ($tf in $scryptFiles) {
    $f = "$fixtureDir\$tf"
    if (-not (Test-Path $f)) { continue }
    $srcHash = Get-Hash $f

    # C++ scrypt -> Python
    Test-RoundTrip "16-CP scrypt $tf" $f "ScryptPw#1" "cpp" @("--kdf","scrypt") "py"
    # C++ scrypt -> C++
    Test-RoundTrip "16-CC scrypt $tf" $f "ScryptPw#1" "cpp" @("--kdf","scrypt") "cpp"
    # Python scrypt -> C++
    $ksFile = Py-Warp $f "ScryptPw#1" @()
    if ($ksFile) {
        $restored = Cpp-Unwarp $ksFile "ScryptPw#1"
        if ($restored -and (Get-Hash $restored) -eq $srcHash) { Write-Result "16-PC scrypt $tf" "PASS" }
        else { Write-Result "16-PC scrypt $tf" "unwarp failed or mismatch" }
    } else { Write-Result "16-PC scrypt $tf" "warp failed" }
}

# =============================================
# GROUP 17: Wrong Password Rejection
# =============================================
Write-Host "`n--- Group 17: Wrong password rejection ---" -ForegroundColor Cyan

$f = "$fixtureDir\rand_4096B.bin"

# C++ warp, wrong password to Python
$ksFile = Cpp-Warp $f "CorrectPw!" @("--kdf","sha256")
if ($ksFile) {
    $restored = Py-Unwarp $ksFile "WrongPw!"
    if (-not $restored) { Write-Result "17-CP wrong pw" "PASS" }
    else { Write-Result "17-CP wrong pw" "decrypted with wrong pw!" }
} else { Write-Result "17-CP wrong pw" "warp failed" }

# Python warp, wrong password to C++
$ksFile = Py-Warp $f "CorrectPw!" @("--sha256")
if ($ksFile) {
    $restored = Cpp-Unwarp $ksFile "WrongPw!"
    if (-not $restored) { Write-Result "17-PC wrong pw" "PASS" }
    else { Write-Result "17-PC wrong pw" "decrypted with wrong pw!" }
} else { Write-Result "17-PC wrong pw" "warp failed" }

# C++ warp, wrong password to C++
$ksFile = Cpp-Warp $f "CorrectPw!" @("--kdf","sha256")
if ($ksFile) {
    $restored = Cpp-Unwarp $ksFile "WrongPw!"
    if (-not $restored) { Write-Result "17-CC wrong pw" "PASS" }
    else { Write-Result "17-CC wrong pw" "decrypted with wrong pw!" }
} else { Write-Result "17-CC wrong pw" "warp failed" }

# Similar passwords (off by one char)
$ksFile = Cpp-Warp $f "MyP@ssword1" @("--kdf","sha256")
if ($ksFile) {
    $restored = Py-Unwarp $ksFile "MyP@ssword2"
    if (-not $restored) { Write-Result "17 similar pw1" "PASS" }
    else { Write-Result "17 similar pw1" "decrypted with similar pw!" }
}

$ksFile = Cpp-Warp $f "MyP@ssword1" @("--kdf","sha256")
if ($ksFile) {
    $restored = Py-Unwarp $ksFile "myP@ssword1"  # case difference
    if (-not $restored) { Write-Result "17 case-diff pw" "PASS" }
    else { Write-Result "17 case-diff pw" "decrypted with wrong case!" }
}

# =============================================
# GROUP 18: Random Combos (randomized settings)
# =============================================
Write-Host "`n--- Group 18: Random combinations ---" -ForegroundColor Cyan

$rng = [System.Random]::new(42)  # fixed seed for reproducibility
$allFiles = Get-ChildItem $fixtureDir -File | Where-Object { $_.Length -le 1048576 } # <=1MB for speed

$cppKdfs = @("sha256", "scrypt")
$cppCompress = @($null, "all", "auto")
$cppTail = @($false, $true)
$directions = @("CP", "PC", "CC")

for ($i = 1; $i -le 50; $i++) {
    $file = $allFiles[$rng.Next($allFiles.Count)]
    $dir = $directions[$rng.Next($directions.Count)]
    $kdf = $cppKdfs[$rng.Next($cppKdfs.Count)]
    $comp = $cppCompress[$rng.Next($cppCompress.Count)]
    $tail = $cppTail[$rng.Next($cppTail.Count)]
    
    $pwChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#%"
    $pwLen = $rng.Next(4, 20)
    $pw = -join (1..$pwLen | ForEach-Object { $pwChars[$rng.Next($pwChars.Length)] })
    
    $srcHash = Get-Hash $file.FullName
    $label = "18-$dir rnd#$i $($file.Name)"

    # Build args
    $cArgs = @("--kdf", $kdf)
    $pArgs = @()
    if ($kdf -eq "sha256") { $pArgs += "--sha256" }
    if ($comp) { $cArgs += @("--compress", $comp); $pArgs += @("--compress", $comp) }
    if ($tail) { $cArgs += "--encrypt-tail"; $pArgs += "--tail" }

    switch ($dir) {
        "CP" {
            $ksFile = Cpp-Warp $file.FullName $pw $cArgs
            if (-not $ksFile) { Write-Result $label "warp failed"; continue }
            $restored = Py-Unwarp $ksFile $pw
            if (-not $restored) { Write-Result $label "unwarp failed"; continue }
            if ((Get-Hash $restored) -eq $srcHash) { Write-Result $label "PASS" }
            else { Write-Result $label "hash mismatch" }
        }
        "PC" {
            $ksFile = Py-Warp $file.FullName $pw $pArgs
            if (-not $ksFile) { Write-Result $label "warp failed"; continue }
            $restored = Cpp-Unwarp $ksFile $pw
            if (-not $restored) { Write-Result $label "unwarp failed"; continue }
            if ((Get-Hash $restored) -eq $srcHash) { Write-Result $label "PASS" }
            else { Write-Result $label "hash mismatch" }
        }
        "CC" {
            $ksFile = Cpp-Warp $file.FullName $pw $cArgs
            if (-not $ksFile) { Write-Result $label "warp failed"; continue }
            $restored = Cpp-Unwarp $ksFile $pw
            if (-not $restored) { Write-Result $label "unwarp failed"; continue }
            if ((Get-Hash $restored) -eq $srcHash) { Write-Result $label "PASS" }
            else { Write-Result $label "hash mismatch" }
        }
    }
}

# =============================================
# GROUP 19: Multi-file folder warp (C++ batch)
# =============================================
Write-Host "`n--- Group 19: Multi-file folder operations ---" -ForegroundColor Cyan

# Create folder with mixed files
$batchDir = "$outDir\batch_input"
Clean-Dir $batchDir
Make-TestFile "$batchDir\small.txt" 100 "text"
Make-TestFile "$batchDir\medium.bin" 50000 "random"
Make-TestFile "$batchDir\large.dat" 500000 "random"
Make-TestFile "$batchDir\tiny.bin" 10 "random"

# Hash all originals
$origHashes = @{}
Get-ChildItem $batchDir -File | ForEach-Object {
    $origHashes[$_.Name] = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
}

# C++ warp all files in folder
$batchOut = "$outDir\batch_warped"
Clean-Dir $batchOut
Get-ChildItem $batchDir -File | ForEach-Object {
    Copy-Item $_.FullName $batchOut
}
Get-ChildItem $batchOut -File | ForEach-Object {
    & $cli warp $_.FullName -p "BatchPw!123" --kdf sha256 2>&1 | Out-Null
}

# Unwarp with C++ and compare
$batchRestore = "$outDir\batch_restored_cc"
Clean-Dir $batchRestore
$ksFiles = Get-ChildItem $batchOut -Filter "*.ks"
$allOk = $true
foreach ($ks in $ksFiles) {
    $tmpFolder = "$outDir\_batch_tmp"
    Clean-Dir $tmpFolder
    Copy-Item $ks.FullName $tmpFolder
    & $cli unwarp "$tmpFolder\$($ks.Name)" -p "BatchPw!123" 2>&1 | Out-Null
    $restored = Get-ChildItem $tmpFolder -File | Where-Object { $_.Extension -ne ".ks" } | Select-Object -First 1
    if ($restored) {
        $h = (Get-FileHash $restored.FullName -Algorithm SHA256).Hash
        if ($origHashes[$restored.Name] -ne $h) { $allOk = $false }
    } else { $allOk = $false }
}
if ($allOk) { Write-Result "19-CC batch 4 files" "PASS" }
else { Write-Result "19-CC batch 4 files" "hash mismatch" }

# Unwarp with Python and compare
$allOk = $true
foreach ($ks in $ksFiles) {
    $restored = Py-Unwarp $ks.FullName "BatchPw!123"
    if ($restored) {
        $rName = [System.IO.Path]::GetFileName($restored)
        $h = (Get-FileHash $restored -Algorithm SHA256).Hash
        if ($origHashes[$rName] -ne $h) { $allOk = $false }
    } else { $allOk = $false }
}
if ($allOk) { Write-Result "19-CP batch 4 files" "PASS" }
else { Write-Result "19-CP batch 4 files" "hash mismatch" }

# =============================================
# GROUP 20: Compress + Tail + various sizes
# =============================================
Write-Host "`n--- Group 20: Compress + Tail combined ---" -ForegroundColor Cyan

$compTailFiles = @("rand_1024B.bin", "rand_4096B.bin", "text_50KB.txt", "rand_100KB.bin", "rand_1MB.bin")
foreach ($tf in $compTailFiles) {
    $f = "$fixtureDir\$tf"
    if (-not (Test-Path $f)) { continue }
    Test-RoundTrip "20-CP comp+tail $tf" $f "CompTail#9" "cpp" @("--kdf","sha256","--compress","all","--encrypt-tail") "py"
    Test-RoundTrip "20-CC comp+tail $tf" $f "CompTail#9" "cpp" @("--kdf","sha256","--compress","all","--encrypt-tail") "cpp"
}

# =============================================
# GROUP 21: ESLock folder lock/unlock roundtrip (with subfolders)
# =============================================
Write-Host "`n--- Group 21: ESLock folder lock/unlock ---" -ForegroundColor Cyan

# --- 21a: Flat folder (no subfolders) ---
$esDir = "$outDir\eslock_flat"
Clean-Dir $esDir
Make-TestFile "$esDir\a.txt" 200 "text"
Make-TestFile "$esDir\b.bin" 5000 "random"
Make-TestFile "$esDir\c.dat" 80000 "random"

$esOrigHashes = @{}
Get-ChildItem $esDir -File | ForEach-Object {
    $esOrigHashes[$_.Name] = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
}

& $cli eslock $esDir -p "flat21a" --size 1024 2>&1 | Out-Null
$lockDir = Get-ChildItem "$outDir" -Directory -Filter "eslock_flat_lock*" | Select-Object -First 1
if ($lockDir) {
    $esFiles = Get-ChildItem $lockDir.FullName -Filter "*.eslock" -Recurse
    if ($esFiles.Count -ge 3) {
        & $cli unlock $lockDir.FullName -p "flat21a" 2>&1 | Out-Null
        $unlockDir = Get-ChildItem "$outDir" -Directory -Filter "eslock_flat_lock*_unlock*" |
            Where-Object { $_.Name -match "_unlock" } | Select-Object -First 1
        if (-not $unlockDir) {
            $unlockDir = Get-ChildItem (Split-Path $lockDir.FullName) -Directory -Filter "*_unlock*" | Select-Object -First 1
        }
        if ($unlockDir) {
            $allOk = $true
            foreach ($kv in $esOrigHashes.GetEnumerator()) {
                $restored = Get-ChildItem $unlockDir.FullName -Recurse -File -Filter $kv.Key | Select-Object -First 1
                if ($restored) {
                    $h = (Get-FileHash $restored.FullName -Algorithm SHA256).Hash
                    if ($h -ne $kv.Value) { $allOk = $false }
                } else { $allOk = $false }
            }
            if ($allOk) { Write-Result "21a flat folder lock/unlock" "PASS" }
            else { Write-Result "21a flat folder lock/unlock" "hash mismatch" }
        } else { Write-Result "21a flat folder lock/unlock" "unlock dir not found" }
    } else { Write-Result "21a flat folder lock/unlock" "lock produced $($esFiles.Count) files" }
} else { Write-Result "21a flat folder lock/unlock" "lock dir not created" }

# --- 21b: Nested subfolders ---
$esNest = "$outDir\eslock_nested"
Clean-Dir $esNest
Make-TestFile "$esNest\root.txt" 300 "text"
Make-TestFile "$esNest\sub1\file1.bin" 4096 "random"
Make-TestFile "$esNest\sub1\file2.txt" 1500 "text"
Make-TestFile "$esNest\sub1\deep\deep1.dat" 10000 "random"
Make-TestFile "$esNest\sub2\alpha.bin" 8000 "random"
$esNestAbs = (Resolve-Path $esNest).Path

$esNestHashes = @{}
Get-ChildItem $esNest -Recurse -File | ForEach-Object {
    $rel = $_.FullName.Substring($esNestAbs.Length + 1)
    $esNestHashes[$rel] = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
}

& $cli eslock $esNest -p "nest21b" --size 1024 2>&1 | Out-Null
$lockNest = Get-ChildItem "$outDir" -Directory -Filter "eslock_nested_lock*" | Select-Object -First 1
if ($lockNest) {
    $esFiles = Get-ChildItem $lockNest.FullName -Filter "*.eslock" -Recurse
    if ($esFiles.Count -ge 5) {
        # Verify subfolder structure exists in locked output
        $subDirs = Get-ChildItem $lockNest.FullName -Directory -Recurse
        $hasStruct = ($subDirs | Where-Object { $_.Name -eq "sub1" }) -and
                     ($subDirs | Where-Object { $_.Name -eq "sub2" }) -and
                     ($subDirs | Where-Object { $_.Name -eq "deep" })
        if (-not $hasStruct) {
            Write-Result "21b nested struct preserved" "subfolder structure lost"
        } else {
            Write-Result "21b nested struct preserved" "PASS"
        }

        & $cli unlock $lockNest.FullName -p "nest21b" 2>&1 | Out-Null
        $unlockNest = Get-ChildItem (Split-Path $lockNest.FullName) -Directory -Filter "$($lockNest.Name)_unlock*" |
            Select-Object -First 1
        if ($unlockNest) {
            $allOk = $true
            foreach ($kv in $esNestHashes.GetEnumerator()) {
                $target = Join-Path $unlockNest.FullName $kv.Key
                if (Test-Path $target) {
                    $h = (Get-FileHash $target -Algorithm SHA256).Hash
                    if ($h -ne $kv.Value) { $allOk = $false }
                } else { $allOk = $false }
            }
            if ($allOk) { Write-Result "21b nested lock/unlock roundtrip" "PASS" }
            else { Write-Result "21b nested lock/unlock roundtrip" "hash mismatch" }
        } else { Write-Result "21b nested lock/unlock roundtrip" "unlock dir not found" }
    } else { Write-Result "21b nested struct preserved" "lock produced $($esFiles.Count) files"; Write-Result "21b nested lock/unlock roundtrip" "skipped" }
} else { Write-Result "21b nested struct preserved" "lock dir not created"; Write-Result "21b nested lock/unlock roundtrip" "skipped" }

# --- 21c: Nested subfolders with password ---
$esPw = "$outDir\eslock_pw"
Clean-Dir $esPw
Make-TestFile "$esPw\secret.txt" 512 "text"
Make-TestFile "$esPw\data\payload.bin" 20000 "random"
Make-TestFile "$esPw\data\inner\core.dat" 50000 "random"

$esPwAbs = (Resolve-Path $esPw).Path
$esPwHashes = @{}
Get-ChildItem $esPw -Recurse -File | ForEach-Object {
    $rel = $_.FullName.Substring($esPwAbs.Length + 1)
    $esPwHashes[$rel] = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
}

& $cli eslock $esPw -p "MySecret#42" --size 2048 2>&1 | Out-Null
$lockPw = Get-ChildItem "$outDir" -Directory -Filter "eslock_pw_lock*" | Select-Object -First 1
if ($lockPw) {
    $esFiles = Get-ChildItem $lockPw.FullName -Filter "*.eslock" -Recurse
    if ($esFiles.Count -ge 3) {
        & $cli unlock $lockPw.FullName -p "MySecret#42" 2>&1 | Out-Null
        $unlockPw = Get-ChildItem (Split-Path $lockPw.FullName) -Directory -Filter "$($lockPw.Name)_unlock*" |
            Select-Object -First 1
        if ($unlockPw) {
            $allOk = $true
            foreach ($kv in $esPwHashes.GetEnumerator()) {
                $target = Join-Path $unlockPw.FullName $kv.Key
                if (Test-Path $target) {
                    $h = (Get-FileHash $target -Algorithm SHA256).Hash
                    if ($h -ne $kv.Value) { $allOk = $false }
                } else { $allOk = $false }
            }
            if ($allOk) { Write-Result "21c nested pw lock/unlock" "PASS" }
            else { Write-Result "21c nested pw lock/unlock" "hash mismatch" }
        } else { Write-Result "21c nested pw lock/unlock" "unlock dir not found" }
    } else { Write-Result "21c nested pw lock/unlock" "lock produced $($esFiles.Count) files" }
} else { Write-Result "21c nested pw lock/unlock" "lock dir not created" }

# --- 21d: Wrong password should fail to decrypt correctly ---
if ($lockPw) {
    & $cli unlock $lockPw.FullName -p "WrongPassword" 2>&1 | Out-Null
    $unlockWrong = Get-ChildItem (Split-Path $lockPw.FullName) -Directory -Filter "$($lockPw.Name)_unlock*" |
        Where-Object { $_.FullName -ne $unlockPw.FullName } |
        Sort-Object Name -Descending | Select-Object -First 1
    if ($unlockWrong) {
        $anyMatch = $false
        foreach ($kv in $esPwHashes.GetEnumerator()) {
            $target = Join-Path $unlockWrong.FullName $kv.Key
            if (Test-Path $target) {
                $h = (Get-FileHash $target -Algorithm SHA256).Hash
                if ($h -eq $kv.Value) { $anyMatch = $true }
            }
        }
        if (-not $anyMatch) { Write-Result "21d wrong pw produces garbage" "PASS" }
        else { Write-Result "21d wrong pw produces garbage" "decrypted to original!" }
    } else { Write-Result "21d wrong pw produces garbage" "PASS" }
}

# --- 21e: In-place lock then in-place unlock ---
$esIp = "$outDir\eslock_inplace"
Clean-Dir $esIp
Make-TestFile "$esIp\ip1.txt" 1000 "text"
Make-TestFile "$esIp\sub\ip2.bin" 8000 "random"

$esIpAbs = (Resolve-Path $esIp).Path
$esIpHashes = @{}
Get-ChildItem $esIp -Recurse -File | ForEach-Object {
    $rel = $_.FullName.Substring($esIpAbs.Length + 1)
    $esIpHashes[$rel] = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
}

& $cli eslock $esIp -p "InPlace!" --size 512 --inplace 2>&1 | Out-Null
# After in-place lock, originals are gone, .eslock files are there
$esLocked = Get-ChildItem $esIp -Filter "*.eslock" -Recurse
if ($esLocked.Count -ge 2) {
    & $cli unlock $esIp -p "InPlace!" --inplace 2>&1 | Out-Null
    $allOk = $true
    foreach ($kv in $esIpHashes.GetEnumerator()) {
        $target = Join-Path $esIp $kv.Key
        if (Test-Path $target) {
            $h = (Get-FileHash $target -Algorithm SHA256).Hash
            if ($h -ne $kv.Value) { $allOk = $false }
        } else { $allOk = $false }
    }
    if ($allOk) { Write-Result "21e in-place lock/unlock" "PASS" }
    else { Write-Result "21e in-place lock/unlock" "hash mismatch" }
} else { Write-Result "21e in-place lock/unlock" "in-place lock produced $($esLocked.Count) files" }

# --- 21f: Single file lock/unlock ---
$esSingle = "$outDir\eslock_single"
Clean-Dir $esSingle
Make-TestFile "$esSingle\alone.bin" 12345 "random"
$singleHash = (Get-FileHash "$esSingle\alone.bin" -Algorithm SHA256).Hash

& $cli eslock "$esSingle\alone.bin" -p "Single" --size 1024 2>&1 | Out-Null
$esFile = Get-ChildItem $esSingle -Filter "*.eslock" | Select-Object -First 1
if ($esFile) {
    & $cli unlock $esFile.FullName -p "Single" 2>&1 | Out-Null
    $restored = Get-ChildItem $esSingle -File | Where-Object { $_.Extension -ne ".eslock" } | Select-Object -First 1
    if ($restored -and (Get-FileHash $restored.FullName -Algorithm SHA256).Hash -eq $singleHash) {
        Write-Result "21f single file lock/unlock" "PASS"
    } else { Write-Result "21f single file lock/unlock" "hash mismatch" }
} else { Write-Result "21f single file lock/unlock" "no .eslock created" }

# =============================================
# SUMMARY
# =============================================
$elapsed = (Get-Date) - $startTime
Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  PASS: $($script:pass)  FAIL: $($script:fail)  SKIP: $($script:skip)  TOTAL: $($script:total)" -ForegroundColor $(if ($script:fail -eq 0) { "Green" } else { "Red" })
Write-Host "  Elapsed: $($elapsed.ToString('hh\:mm\:ss'))" -ForegroundColor Yellow
Write-Host "============================================" -ForegroundColor Cyan

# Cleanup
if (Test-Path $outDir) { Remove-Item $outDir -Recurse -Force -ErrorAction SilentlyContinue }

if ($script:fail -gt 0) { exit 1 } else { exit 0 }
