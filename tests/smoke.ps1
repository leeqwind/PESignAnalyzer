param(
    [Parameter(Mandatory = $true)]
    [string]$Executable
)

$ErrorActionPreference = 'Stop'
$Executable = (Resolve-Path -LiteralPath $Executable).Path
$RepositoryRoot = Split-Path -Parent $PSScriptRoot

function Invoke-Analyzer {
    param([string]$Path)

    Invoke-Arguments @($Path)
}

function Invoke-Arguments {
    param([string[]]$Arguments)

    # Windows PowerShell promotes native stderr to an ErrorRecord. Keep
    # expected diagnostics in the captured output without terminating the test.
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $Executable @Arguments 2>&1 | Out-String
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    [pscustomobject]@{
        ExitCode = $exitCode
        Output = $output
    }
}

function Assert-Match {
    param(
        [string]$Text,
        [string]$Pattern,
        [string]$Message
    )

    if ($Text -notmatch $Pattern) {
        throw "$Message`nOutput:`n$Text"
    }
}

$help = Invoke-Arguments @('--help')
if ($help.ExitCode -ne 0) {
    throw '--help did not return exit code 0.'
}
Assert-Match $help.Output 'Usage: PESignAnalyzer\.exe \[options\] <file>' `
    '--help did not print the standardized usage text.'

$version = Invoke-Arguments @('--version')
if ($version.ExitCode -ne 0) {
    throw '--version did not return exit code 0.'
}
Assert-Match $version.Output '^PESignAnalyzer \d+\.\d+\.\d+' `
    '--version did not print a semantic version.'

$missingInput = Invoke-Arguments @()
if ($missingInput.ExitCode -ne 2) {
    throw 'A missing input file did not return usage exit code 2.'
}

$unknownOption = Invoke-Arguments @('--not-an-option')
if ($unknownOption.ExitCode -ne 2) {
    throw 'An unknown option did not return usage exit code 2.'
}

$missingCatalog = Invoke-Arguments @('--catalog')
if ($missingCatalog.ExitCode -ne 2) {
    throw 'A missing --catalog value did not return usage exit code 2.'
}

$invalidRevocation = Invoke-Arguments @('--revocation', 'sometimes', 'unused.exe')
if ($invalidRevocation.ExitCode -ne 2) {
    throw 'An invalid --revocation value did not return usage exit code 2.'
}

$optionConflict = Invoke-Arguments @(
    '--catalog', 'unused.cat', '--embedded-only', 'unused.exe')
if ($optionConflict.ExitCode -ne 2) {
    throw 'Conflicting catalog options did not return usage exit code 2.'
}

$fixtures = Join-Path $PSScriptRoot 'fixtures'
$signed = Join-Path $fixtures 'signed-overlay.pe'
$member = Join-Path $fixtures 'unsigned.pe'
$memberCatalog = Join-Path $fixtures 'member.cat'
$fixed = Invoke-Arguments @('--verify', '--embedded-only', $signed)
# The fixture root is intentionally absent from the system trust store.
Assert-Match $fixed.Output 'verification\.contentDigest:\s+valid' 'Signed overlay digest mismatch.'
Assert-Match $fixed.Output 'verification\.cmsSignature:\s+valid' 'Fixed signer verification failed.'
Assert-Match $fixed.Output '(?m)^version:\s+V1\s*$' 'Incorrect CMS signer version.'
$fixedCatalog = Invoke-Arguments @('--verify', '--catalog', $memberCatalog, $member)
Assert-Match $fixedCatalog.Output 'signtype:\s+cataloged' 'Fixed catalog member not recognized.'
Assert-Match $fixedCatalog.Output 'verification\.contentDigest:\s+valid' 'Fixed catalog membership mismatch.'
$unrelated = Invoke-Arguments @('--catalog', $memberCatalog, $Executable)
if ($unrelated.ExitCode -ne 3 -or $unrelated.Output -match 'signtype:\s+cataloged') {
    throw "Unrelated catalog supplied signer metadata: $($unrelated.Output)"
}
$missing = Invoke-Arguments @('--catalog', $memberCatalog, (Join-Path $fixtures 'absent.pe'))
if ($missing.ExitCode -ne 3) { throw 'Missing input was classified as a catalog member.' }
$swallowed = Invoke-Arguments @('--catalog', '--verify', $signed)
if ($swallowed.ExitCode -ne 2) { throw 'Missing catalog path consumed --verify.' }
$invalid = Invoke-Arguments @('--embedded-only', (Join-Path $RepositoryRoot 'README.md'))
if ($invalid.ExitCode -ne 3) { throw 'Invalid PE did not report an input error.' }
Assert-Match $invalid.Output 'Invalid PE format' 'Missing PE diagnostic.'
$unsigned = Invoke-Arguments @('--embedded-only', '--', $member)
if ($unsigned.ExitCode -ne 1) { throw 'Unsigned PE returned the wrong exit code.' }
Assert-Match $unsigned.Output 'signtype:\s+none' 'Unsigned PE classification failed.'

$batch = Invoke-Arguments @('--batch', '--embedded-only', $member, (Join-Path $fixtures 'absent.pe'), $signed)
if ($batch.ExitCode -ne 1 -or ([regex]::Matches($batch.Output, '(?m)^filepath:')).Count -ne 3) {
    throw 'Batch analysis lost a report or failed to retain the first failing exit code.'
}

# Exercise multiple legal records independently of certificates installed on the host.
$temporaryFile = Join-Path ([IO.Path]::GetTempPath()) ("PESignAnalyzer-{0}.pe" -f [guid]::NewGuid())
try {
    [byte[]]$pe = [IO.File]::ReadAllBytes($signed)
    $nt = [BitConverter]::ToInt32($pe, 0x3c)
    $optional = $nt + 24
    $directories = if ([BitConverter]::ToUInt16($pe, $optional) -eq 0x10b) { 96 } else { 112 }
    $security = $optional + $directories + 32
    $offset = [BitConverter]::ToInt32($pe, $security)
    $size = [BitConverter]::ToInt32($pe, $security + 4)
    $end = $offset + $size
    [byte[]]$twoRecords = $pe[0..($end - 1)] + $pe[$offset..($end - 1)] + $pe[$end..($pe.Length - 1)]
    [BitConverter]::GetBytes([int]($size * 2)).CopyTo($twoRecords, $security + 4)
    [IO.File]::WriteAllBytes($temporaryFile, $twoRecords)
    $multi = Invoke-Arguments @('--embedded-only', $temporaryFile)
    if ($multi.ExitCode -ne 0 -or ([regex]::Matches($multi.Output, '(?m)^version:\s+V1')).Count -ne 2) {
        throw 'Signer metadata lost one of two certificate records.'
    }

    [byte[]]$plain = [IO.File]::ReadAllBytes($member)
    [byte[]]$otherRecord = $plain + [byte[]](8, 0, 0, 0, 0, 2, 1, 0)
    [BitConverter]::GetBytes([int]$plain.Length).CopyTo($otherRecord, $security)
    [BitConverter]::GetBytes([int]8).CopyTo($otherRecord, $security + 4)
    [IO.File]::WriteAllBytes($temporaryFile, $otherRecord)
    $fallback = Invoke-Arguments @('--catalog', $memberCatalog, $temporaryFile)
    if ($fallback.ExitCode -ne 0) { throw 'Non-PKCS certificate record prevented catalog fallback.' }
    Assert-Match $fallback.Output 'signtype:\s+cataloged' 'Missing catalog fallback.'
}
finally {
    if (Test-Path -LiteralPath $temporaryFile) { Remove-Item -LiteralPath $temporaryFile }
}

$embeddedCandidates = @(
    'C:\Program Files\Git\cmd\git.exe',
    'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
)
$embeddedPath = $embeddedCandidates | Where-Object {
    if (-not (Test-Path -LiteralPath $_)) { return $false }
    (Get-AuthenticodeSignature -LiteralPath $_).SignatureType -eq 'Authenticode'
} | Select-Object -First 1

if ($embeddedPath) {
    $embedded = Invoke-Analyzer $embeddedPath
    if ($embedded.ExitCode -ne 0) {
        throw "Embedded signature analysis failed for $embeddedPath.`n$($embedded.Output)"
    }
    Assert-Match $embedded.Output 'signtype:\s+embedded' `
        'Embedded signature was not identified.'
    Assert-Match $embedded.Output '\|- subject:\s+\S' `
        'Embedded signature did not produce a signer certificate.'

    $verified = Invoke-Arguments @('--verify', $embeddedPath)
    if ($verified.ExitCode -ne 0) {
        throw "Embedded verification failed for $embeddedPath.`n$($verified.Output)"
    }
    Assert-Match $verified.Output 'verification\.contentDigest:\s+valid' `
        'The embedded Authenticode digest was not validated.'
    Assert-Match $verified.Output 'verification\.cmsSignature:\s+valid' `
        'The embedded CMS signature was not validated.'
    Assert-Match $verified.Output 'verification\.overall:\s+valid' `
        'The embedded signature was not reported as valid.'

    $temporaryFile = Join-Path ([IO.Path]::GetTempPath()) `
        ("PESignAnalyzer-{0}.exe" -f [guid]::NewGuid())
    try {
        [IO.File]::Copy($embeddedPath, $temporaryFile)
        $bytes = [IO.File]::ReadAllBytes($temporaryFile)
        $peOffset = [BitConverter]::ToInt32($bytes, 0x3c)
        $optionalSize = [BitConverter]::ToUInt16($bytes, $peOffset + 20)
        $sectionOffset = $peOffset + 24 + $optionalSize
        $rawOffset = [BitConverter]::ToUInt32($bytes, $sectionOffset + 20)
        $bytes[$rawOffset + 16] = $bytes[$rawOffset + 16] -bxor 1
        [IO.File]::WriteAllBytes($temporaryFile, $bytes)
        $tampered = Invoke-Arguments @('--verify', $temporaryFile)
        if ($tampered.ExitCode -ne 3) {
            throw 'Tampered input did not return verification exit code 3.'
        }
        Assert-Match $tampered.Output 'verification\.contentDigest:\s+invalid' `
            'Tampered input was not rejected by the content digest check.'
    }
    finally {
        Remove-Item -LiteralPath $temporaryFile -Force -ErrorAction SilentlyContinue
    }
}

$catalogPath = Join-Path $env:SystemRoot 'System32\notepad.exe'
if (Test-Path -LiteralPath $catalogPath) {
    $signature = Get-AuthenticodeSignature -LiteralPath $catalogPath
    if ($signature.SignatureType -eq 'Catalog') {
        $catalog = Invoke-Analyzer $catalogPath
        if ($catalog.ExitCode -ne 0) {
            throw "Automatic catalog discovery failed.`n$($catalog.Output)"
        }
        Assert-Match $catalog.Output 'signtype:\s+cataloged' `
            'A catalog-only file was not identified automatically.'
        Assert-Match $catalog.Output 'catafile:\s+.+\.cat' `
            'Automatic discovery did not report its catalog path.'

        $catalogVerification = Invoke-Arguments @('--verify', $catalogPath)
        if ($catalogVerification.ExitCode -ne 0) {
            throw "Automatic catalog verification failed.`n$($catalogVerification.Output)"
        }
        Assert-Match $catalogVerification.Output 'verification\.overall:\s+valid' `
            'The automatically discovered catalog was not verified.'

        $embeddedOnly = Invoke-Arguments @('--embedded-only', $catalogPath)
        if ($embeddedOnly.ExitCode -ne 1) {
            throw '--embedded-only did not disable automatic catalog discovery.'
        }

        if ($env:PESIGN_TEST_CATALOG) {
            $explicitCatalog = Invoke-Arguments @('--verify', '--catalog',
                $env:PESIGN_TEST_CATALOG, $catalogPath)
            if ($explicitCatalog.ExitCode -ne 0) {
                throw "Explicit catalog verification failed.`n$($explicitCatalog.Output)"
            }
            Assert-Match $explicitCatalog.Output 'verification\.overall:\s+valid' `
                'Explicit catalog membership was not verified.'
        }
    }
}

Write-Host 'PESignAnalyzer smoke tests passed.'
