# AFL++ wrapper for Windows -> WSL
# Converts Windows paths to WSL paths and runs AFL++ in WSL

param(
    [string[]]$Args
)

# Convert Windows paths to WSL paths
function Convert-ToWslPath {
    param([string]$WindowsPath)

    # Handle absolute Windows paths (C:\ -> /mnt/c/)
    if ($WindowsPath -match '^([A-Z]):') {
        $drive = $matches[1].ToLower()
        $rest = $WindowsPath -replace '^[A-Z]:\\', '' -replace '\\', '/'
        return "/mnt/$drive/$rest"
    }
    return $WindowsPath
}

# Convert all arguments
$WslArgs = @()
foreach ($arg in $Args) {
    if ($arg -like "?:*" -or $arg -like "*\*") {
        # Looks like a path, convert it
        $WslArgs += (Convert-ToWslPath $arg)
    } else {
        $WslArgs += $arg
    }
}

# Run AFL++ in WSL
$WslCmd = "afl-fuzz " + ($WslArgs -join " ")
Write-Host "Running in WSL: $WslCmd" -ForegroundColor Cyan

wsl -d Ubuntu bash -c $WslCmd
