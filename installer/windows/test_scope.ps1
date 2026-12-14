# Check a locally built Shield MSI without installing, repairing or removing software.
# No InstallExecuteSequence and no arbitrary custom actions. Costing uses a private session.
param([Parameter(Mandatory)][string]$Msi)
$ErrorActionPreference = 'Stop'
$installer = New-Object -ComObject WindowsInstaller.Installer
$installer.UILevel = 2
$path = (Resolve-Path -LiteralPath $Msi).Path
$db = $installer.OpenDatabase($path, 0)
function Get-ShieldRows([string]$Sql, [int]$Count) {
    $view = $db.OpenView($Sql)
    try {
        [void]$view.Execute()
        while ($record = $view.Fetch()) {
            $values = @(for ($i = 1; $i -le $Count; ++$i) { $record.StringData($i) })
            ,$values
        }
    } finally { [void]$view.Close() }
}
$seq = @{}
foreach ($r in Get-ShieldRows 'SELECT * FROM InstallUISequence' 3) {
    $seq[$r[0]] = @{ Condition = $r[1]; Order = [int]$r[2] }
}
if (!$seq.ShieldScopeDlg -or $seq.ShieldScopeDlg.Order -ge $seq.FindRelatedProducts.Order) { throw 'Scope dialog must run before product detection.' }
$events = @(Get-ShieldRows "SELECT * FROM ControlEvent WHERE Dialog_ = 'ShieldScopeDlg'" 6)
foreach ($button in 'CurrentUser', 'AllUsers') {
    $session = $installer.OpenPackage($path, 1)
    try {
        $user = $button -eq 'CurrentUser'
        $session.Property('UILevel') = '5'
        if ($session.EvaluateCondition($seq.ShieldScopeDlg.Condition) -ne 1) { throw 'Scope dialog not reachable.' }
        $steps = @($events | Where-Object { $_[1] -eq $button } | Sort-Object { [int]$_[5] })
        if ($steps.Count -ne 3 -or $steps[2][2] -ne 'EndDialog' -or $steps[2][3] -ne 'Return') { throw "Unexpected $button events." }
        foreach ($row in $steps[0..1]) {
            if ($row[2] -notin '[ALLUSERS]', '[MSIINSTALLPERUSER]') { throw 'Unexpected property.' }
            $prop = $row[2].Trim('[]')
            $session.Property($prop) = if ($row[3] -eq '{}') { '' } else { $row[3] }
        }
        $all = $session.Property('ALLUSERS')
        $single = $session.Property('MSIINSTALLPERUSER')
        if (($user -and ($all -or $single -ne '1')) -or (!$user -and ($all -ne '1' -or $single))) { throw 'Wrong context.' }
        $actions = 'AppSearch', 'SetINSTALLFOLDER', 'SetApplicationProgramsFolder', 'CostInitialize', 'FileCost', 'CostFinalize'
        foreach ($action in ($actions | Sort-Object { $seq[$_].Order })) {
            if (!$seq[$action]) { throw "Missing $action." }
            $condition = $seq[$action].Condition
            if ($condition -and $session.EvaluateCondition($condition) -ne 1) { continue }
            if ($action -like 'Set*') {
                $types = @(Get-ShieldRows "SELECT Type FROM CustomAction WHERE Action = '$action'" 1)
                if ($types.Count -ne 1 -or [int]$types[0][0] -ne 51) { throw 'Expected a property assignment.' }
            }
            if ($session.DoAction($action) -ne 1) { throw "Cannot cost $action." }
        }
        $dir = $session.Property('INSTALLFOLDER').TrimEnd('\')
        $menu = $session.Property('ApplicationProgramsFolder').TrimEnd('\')
        $base = if ($user) { $session.Property('ProgramFiles64Folder') } else { [Environment]::GetFolderPath('ProgramFiles') }
        $programs = if ($user) { [Environment]::GetFolderPath('Programs') } else { [Environment]::GetFolderPath('CommonPrograms') }
        if ($dir -ne (Join-Path $base 'Shield') -or $menu -ne (Join-Path $programs 'Shield')) { throw "Wrong target $dir / $menu." }
        foreach ($item in 'ConsolePath', 'UserConsolePath', 'GuiExe', 'ConsoleExe', 'ShellOpenAny') {
            $expected = ($item -ne $(if ($user) { 'ConsolePath' } else { 'UserConsolePath' }))
            if (($session.ComponentRequestState($item) -eq 3) -ne $expected) { throw "$button component mismatch for $item." }
        }
        "$button OK  $dir  $menu"
    } finally { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($session) }
}
