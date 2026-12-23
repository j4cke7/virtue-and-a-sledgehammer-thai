[CmdletBinding()]
param(
    [ValidateSet('Install','Uninstall','Status')][string]$Action = 'Status',
    [string]$GameRoot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$maximumAssetBytes = 1073741824
$Game = @{Title='Virtue and a Sledgehammer'; Process='Sledgehammer-Win64-Shipping'; AppId='3743260'; Build='26488094'; AnyLocation=$true}
# Shared installer steps. The game part sets $Game (Title, Process, AppId, Build, AnyLocation), $GameRoot and $maximumAssetBytes.
function Assert-Hash($Value) {
    if ($Value -isnot [string] -or $Value -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid SHA-256 format.' }
}
function Assert-PositiveInteger($Value, [long]$Maximum) {
    if (($Value -isnot [int] -and $Value -isnot [long]) -or $Value -le 0 -or $Value -gt $Maximum) {
        throw 'Manifest resource bound/type violation.'
    }
}
function Assert-TrueBoolean($Value) {
    if ($Value -isnot [bool] -or $Value -cne $true) { throw 'Runtime attestation requires exact true booleans.' }
}
function Assert-Keys($Object, [string[]]$Keys) {
    if ($null -eq $Object -or $Object -isnot [pscustomobject]) { throw 'Invalid object type.' }
    $actual = @($Object.PSObject.Properties.Name)
    if ($actual.Count -ne $Keys.Count) { throw 'Unsupported object properties.' }
    foreach ($key in $Keys) { if ($actual -cnotcontains $key) { throw "Missing exact property: $key" } }
}
function Read-Json([string]$Path) {
    if ((Get-Item -LiteralPath $Path).Length -gt 1048576) { throw 'JSON resource bound exceeded.' }
    $raw = [IO.File]::ReadAllText($Path)
    # ConvertFrom-Json silently keeps the last of duplicate property names, so they are refused first.
    $sets = New-Object 'Collections.Generic.Stack[object]'
    foreach ($token in [regex]::Matches($raw, '"(?:[^"\\]|\\.)*"|[{}]')) {
        if ($token.Value -eq '{') { $sets.Push((New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase))) }
        elseif ($token.Value -eq '}') { if ($sets.Count -eq 0) { throw 'Invalid JSON nesting.' }; $null = $sets.Pop() }
        elseif ($raw.Substring($token.Index + $token.Length).TrimStart().StartsWith(':')) {
            $name = $token.Value | ConvertFrom-Json
            if ($sets.Count -eq 0 -or !$sets.Peek().Add([string]$name)) { throw 'Duplicate JSON property.' }
        }
    }
    return ($raw | ConvertFrom-Json)
}
function Assert-Identity($Identity) {
    Assert-Keys $Identity @('sha256','size')
    Assert-Hash $Identity.sha256
    Assert-PositiveInteger $Identity.size $maximumAssetBytes
}
function Read-PinnedList([string]$Json) {
    # Assign before @(): PowerShell 5.1 emits a parsed JSON array as one object, so @(ConvertFrom-Json '[]') has one element.
    $list = ConvertFrom-Json $Json
    return ,@($list)
}
function ConvertTo-Map($Object) {
    $map = @{}
    foreach ($property in $Object.PSObject.Properties) { $map[$property.Name] = $property.Value }
    return $map
}
# A new release always installs over an earlier one of the same mod, and its Uninstall removes any of them (user 2026-10-29).
# A package names the earlier releases it knows (ui/shipped_releases.json at build time). What is installed counts as ours
# only when its own evidence matches the current release or exactly one of those; anything else is refused unchanged.
function Find-OwnRelease($Releases, [string]$Key, [string]$Value) {
    $found = @(@($Releases) | Where-Object { $_.$Key -ceq $Value })
    if ($found.Count -eq 1) { return $found[0] }
    return $null
}
function Assert-OwnedFolder([string]$Directory, [hashtable]$Members, [string[]]$Extra = @(), [bool]$Partial = $false) {
    # The folder holds exactly a release's files (name to SHA-256) plus the files its installer writes itself; Partial allows
    # missing ones (an interrupted copy or removal).
    Assert-SafePath $Directory
    $items = @(Get-ChildItem -Force -LiteralPath $Directory)
    foreach ($item in $items) {
        Assert-SafePath $item.FullName
        if ($item.PSIsContainer -or (!$Members.ContainsKey($item.Name) -and @($Extra) -cnotcontains $item.Name)) { throw "Owned folder holds a file this mod did not write: $($item.FullName). Nothing was changed." }
        if ($Members.ContainsKey($item.Name) -and (Get-Sha $item.FullName) -cne $Members[$item.Name]) { throw "Changed file refused: $($item.Name) differs from the release that installed it. Nothing was changed." }
    }
    if (!$Partial -and $items.Count -ne $Members.Count + @($Extra).Count) { throw "Owned folder $Directory has missing files; it is left unchanged." }
}
function Assert-Previous($Previous, [string]$PinnedJson) {
    $pinned = Read-PinnedList $PinnedJson
    $Previous = @($Previous)
    if ($Previous.Count -ne $pinned.Count) { throw 'Unsupported previous output identity.' }
    for ($i = 0; $i -lt $pinned.Count; $i++) {
        if ($Previous[$i].sha256 -cne $pinned[$i].sha256 -or $Previous[$i].size -ne $pinned[$i].size) { throw 'Unsupported previous output identity.' }
    }
}
function Assert-SafePath([string]$Path) {
    $itemPath = [IO.Path]::GetFullPath($Path)
    while ($itemPath) {
        $pathItem = Get-Item -Force -LiteralPath $itemPath -ErrorAction SilentlyContinue
        if ($pathItem -and ($pathItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Reparse point refused: $itemPath"
        }
        $parent = [IO.Path]::GetDirectoryName($itemPath)
        if ($parent -eq $itemPath) { break }
        $itemPath = $parent
    }
}
function Assert-Contained([string]$Root, [string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if (!$full.StartsWith($Root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'Path escape refused.' }
    Assert-SafePath $full
    return $full
}
function Get-Sha([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
    finally { $hasher.Dispose(); $stream.Dispose() }
}
function Get-BytesSha([byte[]]$Bytes) {
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($hasher.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
    finally { $hasher.Dispose() }
}
function Assert-File([string]$Path, $Identity) {
    Assert-SafePath $Path
    if (!(Test-Path -LiteralPath $Path -PathType Leaf) -or (Get-Item -LiteralPath $Path).Length -ne $Identity.size -or (Get-Sha $Path) -cne $Identity.sha256) {
        throw "File missing or corrupt: $Path"
    }
}
function Assert-GameStopped {
    foreach ($gameProcess in @(Get-Process -Name $Game.Process -ErrorAction SilentlyContinue)) {
        # Elevated processes hide their path, so an unknown path counts as this game.
        if ($Game.AnyLocation -or !$gameProcess.Path -or [IO.Path]::GetDirectoryName($gameProcess.Path) -eq $GameRoot) {
            throw "Close $($Game.Title) before changing files."
        }
    }
}
function Find-SteamGame {
    $roots = @()
    foreach ($key in @('HKCU:\Software\Valve\Steam','HKLM:\SOFTWARE\WOW6432Node\Valve\Steam')) {
        $entry = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if ($entry) { foreach ($property in @('SteamPath','InstallPath')) { if ($entry.PSObject.Properties.Name -contains $property) { $roots += $entry.$property } } }
    }
    $libraries = @($roots)
    foreach ($root in $roots) {
        $file = Join-Path $root 'steamapps\libraryfolders.vdf'
        if (Test-Path -LiteralPath $file) { foreach ($match in [regex]::Matches([IO.File]::ReadAllText($file), '"path"\s+"([^"]+)"')) { $libraries += $match.Groups[1].Value.Replace('\\','\') } }
    }
    $games = @()
    foreach ($library in @($libraries | Select-Object -Unique)) {
        $file = Join-Path $library ('steamapps\appmanifest_' + $Game.AppId + '.acf')
        if (Test-Path -LiteralPath $file) {
            $match = [regex]::Match([IO.File]::ReadAllText($file), '"installdir"\s+"([^"]+)"')
            if ($match.Success) { $games += Join-Path (Join-Path $library 'steamapps\common') $match.Groups[1].Value }
        }
    }
    if ($games.Count -eq 1) { return $games[0] }
    # Install.cmd and Uninstall.cmd set THAI_MOD_PICK, so a player picks the folder instead of typing a PowerShell command;
    # a direct or scripted run keeps the error and never waits on a dialog.
    if ($env:THAI_MOD_PICK -eq '1') {
        $picked = Resolve-PickedPath (Select-GameFolder @(Get-GameGuesses $libraries $games))
        if ($picked) { return $picked }
    }
    throw "Cannot identify one Steam installation. Pass -GameRoot with the $($Game.Title) folder (Steam > Manage > Browse local files)."
}
function Get-GameGuesses([string[]]$Libraries, [string[]]$Found) {
    # Steam's own answers first, then any steamapps\common folder holding the game's exe (a missing or stale appmanifest).
    $guesses = @($Found)
    foreach ($library in @($Libraries)) {
        $common = Join-Path $library 'steamapps\common'
        foreach ($folder in @(Get-ChildItem -LiteralPath $common -Directory -ErrorAction SilentlyContinue)) {
            if (Test-Path -LiteralPath (Join-Path $folder.FullName ($Game.Process + '.exe'))) { $guesses += $folder.FullName }
        }
    }
    return @($guesses | Where-Object { $_ } | Select-Object -Unique)
}
function Resolve-PickedPath([string]$Text) {
    # A pasted path may carry quotes or name the exe itself.
    if (!$Text) { return $null }
    $path = $Text.Trim().Trim('"').Trim()
    if (!$path) { return $null }
    if (Test-Path -LiteralPath $path -PathType Leaf) { $path = [IO.Path]::GetDirectoryName($path) }
    if ($path.Length -gt 3) { $path = $path.TrimEnd('\') }
    return $path
}
function Select-GameFolder([string[]]$Guesses) {
    # User 2026-10-28: the folder tree alone was hard to use; a box to paste a path, prefilled with the best guess.
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "$($Game.Title) Thai mod: game folder"
    $form.ClientSize = New-Object System.Drawing.Size(600, 170)
    $form.FormBorderStyle = 'FixedDialog'; $form.MaximizeBox = $false; $form.MinimizeBox = $false
    $form.StartPosition = 'CenterScreen'; $form.TopMost = $true
    $help = New-Object System.Windows.Forms.Label
    $help.Text = "Paste or type the $($Game.Title) folder, or click Browse.`nIn Steam: right-click the game > Manage > Browse local files, then copy the address bar."
    $help.SetBounds(12, 10, 576, 36)
    $box = New-Object System.Windows.Forms.ComboBox
    $box.DropDownStyle = 'DropDown'; $box.SetBounds(12, 52, 480, 24)
    foreach ($guess in @($Guesses)) { [void]$box.Items.Add($guess) }
    if (@($Guesses).Count -gt 0) { $box.Text = @($Guesses)[0] }
    $browse = New-Object System.Windows.Forms.Button
    $browse.Text = 'Browse...'; $browse.SetBounds(500, 51, 88, 26)
    $status = New-Object System.Windows.Forms.Label
    $status.SetBounds(12, 84, 576, 20)
    $update = {
        $path = Resolve-PickedPath $box.Text
        if ($path -and (Test-Path -LiteralPath (Join-Path $path ($Game.Process + '.exe')))) { $status.ForeColor = 'DarkGreen'; $status.Text = "Found $($Game.Process).exe in this folder." }
        else { $status.ForeColor = 'DarkRed'; $status.Text = "$($Game.Process).exe is not in this folder." }
    }
    $box.add_TextChanged($update); $box.add_SelectedIndexChanged($update)
    $browse.add_Click({
        $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
        $dialog.Description = "Select the $($Game.Title) game folder."
        $dialog.ShowNewFolderButton = $false
        $start = Resolve-PickedPath $box.Text
        if ($start -and (Test-Path -LiteralPath $start -PathType Container)) { $dialog.SelectedPath = $start }
        try { if ($dialog.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) { $box.Text = $dialog.SelectedPath } } finally { $dialog.Dispose() }
    })
    $ok = New-Object System.Windows.Forms.Button
    $ok.Text = 'OK'; $ok.SetBounds(412, 128, 84, 28); $ok.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $cancel = New-Object System.Windows.Forms.Button
    $cancel.Text = 'Cancel'; $cancel.SetBounds(504, 128, 84, 28); $cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.AcceptButton = $ok; $form.CancelButton = $cancel
    $form.Controls.AddRange(@($help, $box, $browse, $status, $ok, $cancel))
    & $update
    try { if ($form.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { return $box.Text } } finally { $form.Dispose() }
    return $null
}
function Read-SteamBuild {
    # User decision 2026-10-26: the Steam build label only warns. File hashes decide what may be patched.
    $library = [IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($GameRoot))
    $label = $null
    if ($library) {
        $acf = Join-Path $library ('appmanifest_' + $Game.AppId + '.acf')
        Assert-SafePath $acf
        if (Test-Path -LiteralPath $acf -PathType Leaf) {
            if ((Get-Item -LiteralPath $acf).Length -gt 1048576) { throw 'Steam app manifest bound exceeded.' }
            $text = [IO.File]::ReadAllText($acf)
            $apps = [regex]::Matches($text, '"appid"\s+"([^"\r\n]+)"')
            if ($apps.Count -ne 1 -or $apps[0].Groups[1].Value -cne $Game.AppId) { throw 'Steam app mismatch.' }
            $builds = [regex]::Matches($text, '"buildid"\s+"([^"\r\n]+)"')
            if ($builds.Count -eq 1) { $label = $builds[0].Groups[1].Value }
        }
    }
    if ($label -cne $Game.Build) {
        $seen = if ($label) { "Steam reports build $label" } else { 'Steam build is unknown' }
        Write-Warning "$seen, not the tested build $($Game.Build). Continuing with file hash checks."
    }
    return [pscustomobject]@{Label = $label; Changed = ($null -ne $label -and $label -cne $Game.Build)}
}
# One patch pak in the game's pak folder is the whole mod: Install copies it there, Uninstall removes only that file.
# An earlier release's pak (by SHA-256 and size, ui/shipped_releases.json) counts as this mod's file: Install replaces it,
# Uninstall removes it; any other file with the pak's name is refused.
# Each extra file (an IoStore game's empty container beside the pak, a language folder's files) is this mod's only at the
# SHA-256 and size this package names, or at an earlier release's (its `previous`): Install copies it with the pak, replacing an
# earlier release's file, and Uninstall removes it and then its folder when empty.
$Patch = @{Folder='Sledgehammer/Content/Paks'; Name='Sledgehammer-Windows_P.pak'; Sha='eaa16266663820a11294a112d913613ba2611773aa5ccadeff0ca467c9678d75'; Size=20684254; Test=$false}
$Previous = Read-PinnedList '[{"sha256":"8e6dcaa4eb19676c1ccb078e212a018626edb76f11d06347e1c9186a7954a90f","size":19955756}]'
$Original = ConvertTo-Map (ConvertFrom-Json '{"Sledgehammer/Content/Paks/Sledgehammer-Windows.pak":"30f8db8a1e29bf637afc529903e71894b561530715c8a42ba49d624199ad59be","Sledgehammer/Content/SelkieLocalization/en/en_dict.csv":"cafc1493693658b8c30b040f33ffa3fa798368511712de11f1ee256b9c51ae99"}')
$Processes = Read-PinnedList '["Sledgehammer-Win64-Shipping", "Sledgehammer-Win64-Shipping"]'
$Extra = Read-PinnedList '[{"member":"Sledgehammer-Windows_P.ucas","target":"Sledgehammer/Content/Paks/Sledgehammer-Windows_P.ucas","sha256":"8c896eae292ab81bb0d266d07dcfa1d2c4746db6149f719f074fbee28a7cacb7","size":64,"previous":[]},{"member":"Sledgehammer-Windows_P.utoc","target":"Sledgehammer/Content/Paks/Sledgehammer-Windows_P.utoc","sha256":"16ab2eae12b4deebff7c4d8b4f8a6525e61501673dc7a7483b45fc923b29c3bc","size":206,"previous":[]},{"member":"Sledgehammer/Content/SelkieLocalization/th/th_dict.csv","target":"Sledgehammer/Content/SelkieLocalization/th/th_dict.csv","sha256":"11e125debbeca8250b417ceeedc2e9cf785d04059e6f2daffee9abb985fc3a40","size":393081,"previous":[{"sha256":"ff952c08d8136c4886e87e29feeedc2baed2a19e7c98107869fd644669b1e3be","size":392996}]},{"member":"Sledgehammer/Content/SelkieLocalization/th/th_metadata.json","target":"Sledgehammer/Content/SelkieLocalization/th/th_metadata.json","sha256":"11ae444304fa9228adef90e501e6c92488e370a7c9f7f2758bc864a6402335cd","size":133,"previous":[]}]'
# A game that keeps its chosen language in a save (package.language_reset in ui/games.json) shows missing strings once this mod's
# language folder is gone, so Uninstall writes the game's own language back in place of this mod's: the same byte length, the save
# copied beside this script first. A save naming another language, or a shape not recognised, is left as it is.
$Reset = Read-PinnedList '[{"folder":"Sledgehammer/UserDir/Saved/SaveGames","file":"SharedGameSettings.sav","key":"CultureToStartTheGame","from":"th","to":"en"}]'

function Find-Bytes([byte[]]$Data, [byte[]]$Pattern, [int]$From, [int]$Until) {
    for ($i = $From; $i -le [Math]::Min($Until, $Data.Length - $Pattern.Length); $i++) {
        $j = 0
        while ($j -lt $Pattern.Length -and $Data[$i + $j] -eq $Pattern[$j]) { $j++ }
        if ($j -eq $Pattern.Length) { return $i }
    }
    return -1
}

function Reset-Language($Rule) {
    $folder = Assert-Contained $GameRoot (Join-Path $GameRoot $Rule.folder)
    if (!(Test-Path -LiteralPath $folder -PathType Container)) { return }
    $ascii = [Text.Encoding]::ASCII
    foreach ($user in @(Get-ChildItem -LiteralPath $folder -Directory)) {
        $save = Assert-Contained $GameRoot (Join-Path $user.FullName $Rule.file)
        if (!(Test-Path -LiteralPath $save -PathType Leaf)) { continue }
        $data = [IO.File]::ReadAllBytes($save)
        # the property's name, then its type (FString "StrProperty"), then within its header the value as a one-byte-per-char FString
        $name = [byte[]](@([byte]($Rule.key.Length + 1), 0, 0, 0) + $ascii.GetBytes($Rule.key) + @([byte]0, 12, 0, 0, 0) + $ascii.GetBytes('StrProperty') + @([byte]0))
        $key = Find-Bytes $data $name 0 $data.Length
        if ($key -lt 0) { continue }
        $value = [byte[]](@([byte]($Rule.from.Length + 1), 0, 0, 0) + $ascii.GetBytes($Rule.from) + @([byte]0))
        $at = Find-Bytes $data $value ($key + $name.Length) ($key + $name.Length + 16)
        if ($at -lt 0) { continue }
        $copy = Join-Path $PSScriptRoot ('save-before-uninstall-' + $user.Name + '-' + $Rule.file)
        [IO.File]::WriteAllBytes($copy, $data)
        $ascii.GetBytes($Rule.to).CopyTo($data, $at + 4)
        [IO.File]::WriteAllBytes($save + '.thai-install', $data)
        [IO.File]::Replace($save + '.thai-install', $save, [NullString]::Value)
        Write-Output "Set the game's language back to $($Rule.to) in $save (the save before: $copy)."
    }
}

try {
    if ($Patch.Test) { Write-Warning 'TEST PACKAGE: for the in-game check only, not a release.' }
    Assert-SafePath $PSScriptRoot
    $source = Join-Path $PSScriptRoot $Patch.Name
    $identity = [pscustomobject]@{sha256=$Patch.Sha; size=$Patch.Size}
    Assert-File $source $identity
    if (!$GameRoot) { $GameRoot = Find-SteamGame }
    $GameRoot = [IO.Path]::GetFullPath($GameRoot).TrimEnd([char[]]@('\','/'))
    Assert-SafePath $GameRoot
    $null = Read-SteamBuild
    $target = Assert-Contained $GameRoot (Join-Path (Join-Path $GameRoot $Patch.Folder) $Patch.Name)
    $present = Test-Path -LiteralPath $target -PathType Leaf
    $size = if ($present) { (Get-Item -LiteralPath $target).Length } else { -1 }
    $digest = if ($present) { Get-Sha $target } else { '' }
    $ours = $present -and $size -eq $Patch.Size -and $digest -ceq $Patch.Sha
    $earlier = $false
    if ($present -and !$ours) { foreach ($old in $Previous) { if ($old.size -eq $size -and $old.sha256 -ceq $digest) { $earlier = $true } } }
    $extras = @(foreach ($file in $Extra) {
        Assert-File (Join-Path $PSScriptRoot $file.member) $file
        $path = Assert-Contained $GameRoot (Join-Path $GameRoot $file.target)
        $there = Test-Path -LiteralPath $path -PathType Leaf
        $length = if ($there) { (Get-Item -LiteralPath $path).Length } else { -1 }
        $hash = if ($there) { Get-Sha $path } else { '' }
        $mine = $there -and $length -eq $file.size -and $hash -ceq $file.sha256
        $old = $false
        if ($there -and !$mine) { foreach ($prior in $file.previous) { if ($prior.size -eq $length -and $prior.sha256 -ceq $hash) { $old = $true } } }
        [pscustomobject]@{Path=$path; Source=(Join-Path $PSScriptRoot $file.member); Identity=$file; Present=$there; Ours=$mine; Earlier=$old}
    })
    $foreign = @($extras | Where-Object { $_.Present -and !$_.Ours -and !$_.Earlier })
    $complete = @($extras | Where-Object { !$_.Ours }).Count -eq 0
    $older = $earlier -or @($extras | Where-Object { $_.Earlier }).Count
    if ($Action -eq 'Status') {
        $state = if ($ours -and $complete) { 'installed' } elseif (($present -and !$ours -and !$earlier) -or $foreign.Count) { 'a different file has this name' } elseif ($older) { 'an earlier release is installed; Install updates it' } elseif ($ours -or @($extras | Where-Object { $_.Ours }).Count) { 'partly installed; Install completes it' } else { 'not installed' }
        Write-Output "$($Game.Title) Thai: $state ($target)"
        exit 0
    }
    foreach ($name in $Processes) {
        if (@(Get-Process -Name $name -ErrorAction SilentlyContinue).Count) { throw "Close $($Game.Title) before changing files." }
    }
    if ($present -and !$ours -and !$earlier) { throw "$($Patch.Name) in the game folder is not this mod's file. Nothing was changed." }
    foreach ($file in $foreign) { throw "$($file.Identity.target) in the game folder is not this mod's file. Nothing was changed." }
    if ($Action -eq 'Install') {
        foreach ($name in $Original.Keys) {
            $path = Assert-Contained $GameRoot (Join-Path $GameRoot $name)
            if (!(Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Sha $path) -cne $Original[$name]) {
                throw "$name is not the game file this mod was built for. Nothing was changed."
            }
        }
        # Every copy is staged and hash-checked before any file takes its name, so a failed copy changes nothing.
        $moves = @()
        if (!$ours) { $moves += [pscustomobject]@{Source=$source; Target=$target; Sha=$Patch.Sha; Replace=$earlier} }
        foreach ($file in $extras) { if (!$file.Ours) { $moves += [pscustomobject]@{Source=$file.Source; Target=$file.Path; Sha=$file.Identity.sha256; Replace=$file.Earlier} } }
        try {
            foreach ($move in $moves) {
                $folder = [IO.Path]::GetDirectoryName($move.Target)
                if (!(Test-Path -LiteralPath $folder -PathType Container)) { $null = New-Item -ItemType Directory -Path $folder }
                Copy-Item -LiteralPath $move.Source -Destination ($move.Target + '.thai-install') -Force
                if ((Get-Sha ($move.Target + '.thai-install')) -cne $move.Sha) { throw 'The copy failed its hash check. Nothing was changed.' }
            }
        } catch {
            foreach ($move in $moves) { Remove-Item -LiteralPath ($move.Target + '.thai-install') -Force -ErrorAction SilentlyContinue }
            throw
        }
        foreach ($move in $moves) {
            if ($move.Replace) { [IO.File]::Replace($move.Target + '.thai-install', $move.Target, [NullString]::Value) } else { Move-Item -LiteralPath ($move.Target + '.thai-install') -Destination $move.Target }
        }
        Assert-File $target $identity
        foreach ($file in $extras) { Assert-File $file.Path $file.Identity }
        Write-Output "Installed $($Patch.Name) into $([IO.Path]::GetDirectoryName($target))."
    } else {
        if ($ours -or $earlier) { Remove-Item -LiteralPath $target -Force }
        foreach ($file in $extras) {
            if (!$file.Ours -and !$file.Earlier) { continue }
            Remove-Item -LiteralPath $file.Path -Force
            $folder = [IO.Path]::GetDirectoryName($file.Path)
            if (!@(Get-ChildItem -Force -LiteralPath $folder).Count) { Remove-Item -LiteralPath $folder -Force }
        }
        if (Test-Path -LiteralPath $target) { throw "Uninstall left $target in place." }
        foreach ($file in $extras) { if (Test-Path -LiteralPath $file.Path) { throw "Uninstall left $($file.Path) in place." } }
        foreach ($rule in $Reset) { Reset-Language $rule }
        $removed = New-Object System.Collections.Generic.List[string]
        if ($ours -or $earlier) { $removed.Add($Patch.Name) }
        foreach ($file in $extras) { if ($file.Ours -or $file.Earlier) { $removed.Add([IO.Path]::GetFileName($file.Path)) } }
        if ($removed.Count) { Write-Output "Removed $($removed -join ', '); the game's own installed files were not touched." }
        else { Write-Output "This mod's files were not in the game folder; nothing was removed." }
    }
    exit 0
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
