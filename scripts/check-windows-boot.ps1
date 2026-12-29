# Start a machine with a Windows bundle and run a command in it.
#
#   check-windows-boot.ps1 path\to\smolvm.exe
#
# A bundle whose krun.dll crashes at VM boot fails every try at once. A good one
# passes, but on GitHub's Windows runners, which are virtual machines
# themselves, about a third of boots stop answering, whichever library they
# use. So one boot that works is a pass, and a boot that hangs is tried again.
param([Parameter(Mandatory)][string]$Smolvm)
$ErrorActionPreference = 'Stop'
$tries = 6
foreach ($try in 1..$tries) {
    # Files, not pipes: a VM left behind by a hung try would hold a pipe open.
    $vm = Start-Process $Smolvm -ArgumentList 'machine', 'run', '--', 'echo', 'booted' `
        -RedirectStandardOutput "out$try.txt" -RedirectStandardError "err$try.txt" -PassThru -NoNewWindow
    $null = $vm.Handle # Without it the exit code is not kept.
    if ($vm.WaitForExit(45000)) {
        $out = "$(Get-Content "out$try.txt" -Raw)".Trim()
        if ($vm.ExitCode -eq 0 -and $out -eq 'booted') { "try ${try}: booted"; exit 0 }
        "try ${try}: exit code $($vm.ExitCode), output [$out]"
        Get-Content "err$try.txt"
    } else {
        "try ${try}: no answer in 45 s"
        Get-Process smolvm -ErrorAction SilentlyContinue | Stop-Process -Force
    }
}
"no machine booted in $tries tries"
exit 1
