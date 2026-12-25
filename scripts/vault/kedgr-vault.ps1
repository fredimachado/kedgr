#Requires -Version 7.4
# kedgr-vault: keep copies of Kedgr key files and secrets in a Bitwarden vault.
# Layout: docs/user-guide.md "Copy the key to a Bitwarden vault".

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

class VaultFailure : Exception {
    VaultFailure([string]$message) : base($message) {}
}

$usage = @(
    'usage: kedgr-vault keys [--project PROJECT] [-e ENV] [--folder NAME | --no-folder]'
    '     kedgr-vault keys get [--project PROJECT] [-e ENV]'
    '     kedgr-vault secret new NAME -e ENV [--paste | [--format hex|alnum] [--bytes N]] [--registry HOST] [--replace] [--folder NAME | --no-folder]'
    '     kedgr-vault secret from-vault NAME -e ENV [--registry HOST]'
) -join [Environment]::NewLine
$lockedMessage = 'the vault is locked: unlock it with bw, set BW_SESSION, then run this again'
$notLoggedInMessage = 'bw is not logged in: log in and unlock with bw, set BW_SESSION, then run this again'

function Exit-Usage([string]$Message) {
    [Console]::Error.WriteLine("kedgr-vault: $Message")
    [Console]::Error.WriteLine($usage)
    exit 2
}

function Exit-Vault([string]$Message) {
    [Console]::Error.WriteLine("kedgr-vault: $Message")
    exit 1
}

function Exit-Backfill {
    [Console]::Error.WriteLine('kedgr-vault: bw failed with KeyIdBackfillError: this bw calls an endpoint that Vaultwarden does not serve yet (dani-garcia/vaultwarden#7750).')
    Exit-Vault 'use bw 2026.8.0 with Vaultwarden until it does.'
}

function Invoke-Bw([string]$Step, [string[]]$Arguments, [string]$InputText) {
    # Batch shims pass arguments through cmd.exe.
    if (([IO.Path]::GetExtension($bw) -in '.cmd', '.bat') -and ($Arguments -match '[%&|<>^!"]')) {
        throw [VaultFailure]::new("bw could not $Step (bw.cmd cannot pass an argument safely: use the standalone bw.exe)")
    }
    # A caller can opt into terminating errors for native exit codes.
    $PSNativeCommandUseErrorActionPreference = $false
    $all = if ($PSBoundParameters.ContainsKey('InputText')) {
        $InputText | & $bw --nointeraction @Arguments 2>&1
    } else {
        & $bw --nointeraction @Arguments 2>&1
    }
    $code = $LASTEXITCODE
    if ($code -eq 0) {
        return @($all | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] }) -join "`n"
    }
    $err = @($all | Where-Object { $_ -is [Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }) -join "`n"
    if ($err.Contains('KeyIdBackfillError') -or $err.Contains('API call failed during user key id backfill')) { Exit-Backfill }
    if ($err.Contains('Vault is locked.')) { Exit-Vault $lockedMessage }
    if ($err.Contains('You are not logged in.')) { Exit-Vault $notLoggedInMessage }
    if ($err.Contains('Premium status is required to use this feature.')) {
        throw [VaultFailure]::new('the vault needs Premium or an organization for attachments')
    }
    throw [VaultFailure]::new("bw could not $Step (exit $code)")
}

function ConvertFrom-BwToken([Newtonsoft.Json.Linq.JToken]$Token) {
    if ($Token -is [Newtonsoft.Json.Linq.JObject]) {
        $object = [Management.Automation.OrderedHashtable]::new()
        foreach ($property in $Token.Properties()) {
            $object[$property.Name] = ConvertFrom-BwToken $property.Value
        }
        return $object
    }
    if ($Token -is [Newtonsoft.Json.Linq.JArray]) {
        $items = [Collections.Generic.List[object]]::new()
        foreach ($entry in $Token.Children()) {
            $items.Add((ConvertFrom-BwToken $entry))
        }
        return ,($items.ToArray())
    }
    return ([Newtonsoft.Json.Linq.JValue]$Token).Value
}

function Assert-BwId([string]$Step, [object]$Id) {
    if ($Id -isnot [string] -or $Id -cnotmatch '^[0-9A-Za-z][0-9A-Za-z-]*\z') {
        throw [VaultFailure]::new("bw could not $Step (unexpected output)")
    }
}

function ConvertFrom-BwJson([string]$Step, [string]$Text, [string]$Shape) {
    $message = "bw could not $Step (unexpected output)"
    try {
        # Keep string values verbatim, including date-like folder names on PowerShell 7.4.
        $reader = [Newtonsoft.Json.JsonTextReader]::new([IO.StringReader]::new($Text))
        try {
            $reader.DateParseHandling = [Newtonsoft.Json.DateParseHandling]::None
            $token = [Newtonsoft.Json.Linq.JToken]::ReadFrom($reader)
            if ($reader.Read()) { throw [VaultFailure]::new($message) }
            $data = ConvertFrom-BwToken $token
        } finally {
            $reader.Close()
        }
    } catch {
        throw [VaultFailure]::new($message)
    }
    if ($Shape -cin 'items', 'folders' -and $data -is [array]) {
        foreach ($item in $data) {
            if ($item -isnot [hashtable] -or $item['name'] -isnot [string]) {
                throw [VaultFailure]::new($message)
            }
            $hasNullFolderId = $Shape -ceq 'folders' -and $item.ContainsKey('id') -and $null -eq $item['id']
            if ($item['id'] -isnot [string] -and -not $hasNullFolderId) {
                throw [VaultFailure]::new($message)
            }
        }
        return ,$data
    }
    if ($data -is [hashtable]) {
        if ($Shape -ceq 'object') { return $data }
        if ($Shape -ceq 'status' -and $data['status'] -is [string]) { return $data }
        if ($Shape -ceq 'id' -or ($Shape -ceq 'attachment' -and $data['attachments'] -is [array])) {
            Assert-BwId $Step $data['id']
            return $data
        }
    }
    throw [VaultFailure]::new($message)
}

function Require-Unlocked {
    $text = Invoke-Bw 'report its status' @('status')
    $status = ConvertFrom-BwJson 'report its status' $text 'status'
    switch -CaseSensitive ($status['status']) {
        'unlocked' {}
        'unauthenticated' { Exit-Vault $notLoggedInMessage }
        default { Exit-Vault $lockedMessage }
    }
    $null = Invoke-Bw 'sync the vault' @('sync')
}

function Invoke-BwCreate([string]$Step, [string]$Object, [string]$Json) {
    $encoded = Invoke-Bw 'encode the request' @('encode') $Json
    if ([string]::IsNullOrEmpty($encoded)) {
        throw [VaultFailure]::new('bw could not encode the request (unexpected output)')
    }
    $text = Invoke-Bw $Step @('create', $Object) $encoded
    ConvertFrom-BwJson $Step $text 'id'
}

function Find-Items([string]$Note, [switch]$Archived) {
    $arguments = @('list', 'items', '--search', $Note)
    if ($Archived) { $arguments += '--archived' }
    $text = Invoke-Bw 'list items' $arguments
    $items = ConvertFrom-BwJson 'list items' $text 'items'
    $items | Where-Object { [string]::Equals($_['name'], $Note, [StringComparison]::Ordinal) }
}

function Test-PersonalNote([hashtable]$Item) {
    $type = $Item['type']
    return ($type -is [long] -or $type -is [double]) -and $type -eq 2 -and $null -eq $Item['organizationId']
}

# Looks the folder up without writing. Sets $folderState.Id ($null with --no-folder), or Missing
# when the folder must be created, or Error; a second call keeps the result.
function Find-Folder {
    if (-not $folderState.Resolved) {
        $folderState.Resolved = $true
        try {
            if (-not $noFolder) {
                $text = Invoke-Bw 'list folders' @('list', 'folders')
                $folders = ConvertFrom-BwJson 'list folders' $text 'folders'
                $matches = @($folders | Where-Object {
                    -not [string]::IsNullOrEmpty($_['id']) -and [string]::Equals($_['name'], $folder, [StringComparison]::Ordinal)
                })
                switch ($matches.Count) {
                    0 { $folderState.Missing = $true }
                    1 {
                        Assert-BwId 'list folders' $matches[0]['id']
                        $folderState.Id = $matches[0]['id']
                    }
                    default { throw [VaultFailure]::new("the vault has $($matches.Count) folders named `"$folder`"") }
                }
            }
        } catch [VaultFailure] {
            $folderState.Error = $_.Exception.Message
        }
    }
    if ($null -ne $folderState.Error) { throw [VaultFailure]::new($folderState.Error) }
}

# Returns the folder id, creating the folder when Find-Folder did not find it.
function Resolve-Folder {
    Find-Folder
    # Index access: the keys state has no Missing key until Find-Folder sets one.
    if ($folderState['Missing']) {
        try {
            $json = ConvertTo-Json -InputObject @{name = $folder} -Compress
            $created = Invoke-BwCreate 'create the folder' 'folder' $json
            $folderState.Id = $created['id']
            $folderState.Missing = $false
        } catch [VaultFailure] {
            $folderState.Error = $_.Exception.Message
            throw
        }
    }
    return $folderState.Id
}

function New-Note([string]$Note, [string]$Text, [object[]]$Fields) {
    $payload = [ordered]@{
        organizationId = $null
        folderId = (Resolve-Folder)
        type = 2
        name = $Note
        notes = $Text
        favorite = $false
        fields = $Fields
        login = $null
        secureNote = @{type = 0}
        card = $null
        identity = $null
        reprompt = 1
    }
    $json = ConvertTo-Json -InputObject $payload -Depth 10 -Compress
    Invoke-BwCreate 'create the note' 'item' $json
}

# Returns the one item of $Items, all named $Note, when it is a personal Secure Note.
function Select-KeyNote([object[]]$Items, [string]$Note) {
    if ($Items.Count -gt 1) { throw [VaultFailure]::new("the vault has $($Items.Count) items named `"$Note`"") }
    if (-not (Test-PersonalNote $Items[0])) {
        throw [VaultFailure]::new("the vault item `"$Note`" is not a personal Secure Note")
    }
    Assert-BwId 'list items' $Items[0]['id']
    return $Items[0]
}

function Resolve-EnvNote([string]$Project, [string]$Env) {
    $note = "kedgr $Project/$Env key"
    $items = @(Find-Items $note)
    switch ($items.Count) {
        0 {
            if (@(Find-Items $note -Archived).Count -ne 0) {
                throw [VaultFailure]::new("the vault item `"$note`" is archived: unarchive it, then run this again")
            }
            $text = "Encryption key copies for the Kedgr environment $Project/$Env. Each attachment is one key; the part of its name before .key is the key ID. Keep every attachment: backups and state snapshots need the key they were made with. To rebuild a server, download the attachment and pass it to kedgr setup with --key-file."
            $item = New-Note $note $text @()
            return @{Item = $item; Step = 'create the note'; Error = $null}
        }
        default { return @{Item = (Select-KeyNote $items $note); Step = 'list items'; Error = $null} }
    }
}

function Get-Attachments([hashtable]$Item, [string]$Step) {
    $attachments = $Item['attachments']
    if ($null -eq $attachments) { return }
    if ($attachments -isnot [array]) {
        throw [VaultFailure]::new("bw could not $Step (unexpected output)")
    }
    foreach ($attachment in $attachments) {
        if ($attachment -isnot [hashtable] -or $attachment['id'] -isnot [string] -or $attachment['fileName'] -isnot [string]) {
            throw [VaultFailure]::new("bw could not $Step (unexpected output)")
        }
        $attachment
    }
}

function Find-Attachments([hashtable]$Item, [string]$Name) {
    Get-Attachments $Item 'attach the file' |
        Where-Object { [string]::Equals($_['fileName'], $Name, [StringComparison]::Ordinal) }
}

# Downloads the one attachment of $Attachments, all named $Name, runs $Use with the path of the download and removes it.
function Use-Attachment([object[]]$Attachments, [string]$Name, [string]$ItemId, [string]$Step, [scriptblock]$Use) {
    if ($Attachments.Count -gt 1) {
        throw [VaultFailure]::new("the note has $($Attachments.Count) attachments named $Name")
    }
    Assert-BwId $Step $Attachments[0]['id']
    $download = Join-Path $work.FullName $Name
    try {
        $null = Invoke-Bw "download the vault's copy" @('get', 'attachment', $Attachments[0]['id'], '--itemid', $ItemId, '--output', $download)
        if (-not [IO.File]::Exists($download)) {
            throw [VaultFailure]::new("bw could not download the vault's copy (unexpected output)")
        }
        & $Use $download
    } finally {
        Remove-Item -LiteralPath $download -Force -ErrorAction SilentlyContinue
    }
}

function Confirm-Attachment([object[]]$Attachments, [IO.FileInfo]$File, [string]$ItemId, [string]$Step) {
    Use-Attachment $Attachments $File.Name $ItemId $Step {
        param([string]$Download)
        try {
            $same = (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash -ceq
                (Get-FileHash -LiteralPath $Download -Algorithm SHA256).Hash
        } catch {
            throw [VaultFailure]::new("could not compare the vault's copy with this file")
        }
        if (-not $same) {
            throw [VaultFailure]::new("the vault's copy differs from this file: delete that attachment in the vault, then run this again")
        }
    }
}

function Save-Key([IO.FileInfo]$File, [hashtable]$NoteState) {
    try {
        if ($null -ne $NoteState.Error) { throw [VaultFailure]::new($NoteState.Error) }
        $attachments = @(Find-Attachments $NoteState.Item $File.Name)
        $status = 'already saved'
        if ($attachments.Count -eq 0) {
            $text = Invoke-Bw 'attach the file' @('create', 'attachment', '--file', $File.FullName, '--itemid', $NoteState.Item['id'])
            $NoteState.Item = ConvertFrom-BwJson 'attach the file' $text 'attachment'
            $NoteState.Step = 'attach the file'
            $attachments = @(Find-Attachments $NoteState.Item $File.Name)
            if ($attachments.Count -eq 0) {
                throw [VaultFailure]::new('bw could not attach the file (unexpected output)')
            }
            $status = 'saved'
        }
        Confirm-Attachment $attachments $File $NoteState.Item['id'] $NoteState.Step
        [Console]::Out.WriteLine("$($File.Name): $status")
        return $true
    } catch [VaultFailure] {
        [Console]::Out.WriteLine("$($File.Name): not saved: $($_.Exception.Message)")
        return $false
    }
}

# Runs $Body with a private temporary folder in $work, reports its VaultFailure and removes the folder.
function Use-WorkFolder([scriptblock]$Body) {
    try {
        $work = [IO.Directory]::CreateTempSubdirectory('kedgr-vault-')
    } catch {
        Exit-Vault 'could not make a private temporary folder'
    }
    try {
        & $Body
    } catch [VaultFailure] {
        Exit-Vault $_.Exception.Message
    } finally {
        # A scanner can hold a freshly downloaded file briefly.
        for ($attempt = 1; $attempt -le 5; $attempt++) {
            Remove-Item -LiteralPath $work.FullName -Recurse -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path -LiteralPath $work.FullName)) { break }
            if ($attempt -lt 5) { Start-Sleep -Milliseconds 500 }
        }
        if (Test-Path -LiteralPath $work.FullName) {
            Exit-Vault "could not remove the private temporary folder $($work.FullName): delete it by hand"
        }
    }
}

# Hands the downloaded key to kedgr key save, which checks it and never replaces a file. Returns saved or already saved.
function Save-DownloadedKey([string]$Download) {
    $PSNativeCommandUseErrorActionPreference = $false
    $all = & $kedgr key save $Download --json 2>&1
    $code = $LASTEXITCODE
    if ($code -eq 0) {
        $answer = ConvertFrom-KedgrJson (@($all | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] }) -join "`n")
        if ($answer['Ok'] -and $answer['Data'] -is [hashtable] -and $answer['Data']['status'] -is [string]) {
            if (Test-Token $answer['Data']['status'] 'saved') { return 'saved' }
            if (Test-Token $answer['Data']['status'] 'already_saved') { return 'already saved' }
        }
    }
    if ($code -eq 1) {
        # The refusal is the last line: a warning can come before it.
        $reason = @($all | Where-Object { $_ -is [Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }) |
            Select-Object -Last 1
        $reason = "$reason" -replace '[\x00-\x1f\x7f]', ''
        if ($reason.Length -ne 0) { throw [VaultFailure]::new($reason) }
    }
    if ($code -eq 2) { Exit-Vault 'this kedgr has no key save: update it with kedgr update' }
    throw [VaultFailure]::new("kedgr key save failed (exit $code)")
}

# Saves the vault's key copies of the selected environments on this machine. It only reads the vault.
function Invoke-KeysGet([string]$Project, [string]$Environment) {
    $kedgrCommand = Get-Command kedgr -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $kedgrCommand) { Exit-Vault 'kedgr is not on PATH: install the Kedgr CLI' }
    $kedgr = $kedgrCommand.Path
    Use-WorkFolder {
        Require-Unlocked
        $items = ConvertFrom-BwJson 'list items' (Invoke-Bw 'list items' @('list', 'items', '--search', 'kedgr')) 'items'
        # The items named like a selected key note, by that name, and the note's name of each key file.
        $notes = [Collections.Generic.Dictionary[string,Collections.Generic.List[object]]]::new([StringComparer]::Ordinal)
        $files = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        foreach ($item in $items) {
            $note = $item['name']
            if ($note -cnotmatch '^kedgr ([a-z0-9][a-z0-9_-]{0,62})/([a-z0-9][a-z0-9-]{0,62}) key\z') { continue }
            $prefix = "kedgr.$($Matches[1]).$($Matches[2])."
            if (($Project -ne '' -and $Project -cne $Matches[1]) -or ($Environment -ne '' -and $Environment -cne $Matches[2])) { continue }
            if (-not $notes.ContainsKey($note)) { $notes[$note] = [Collections.Generic.List[object]]::new() }
            $notes[$note].Add($item)
            foreach ($attachment in (Get-Attachments $item 'list items')) {
                if ($attachment['fileName'] -cmatch "^$([regex]::Escape($prefix))[0-9a-f]{16}\.key\z") {
                    $files[$attachment['fileName']] = $note
                }
            }
        }
        if ($files.Count -eq 0) {
            Exit-Vault 'the vault has no key copies for this selection: an archived note must be unarchived first'
        }
        [string[]]$names = @($files.Keys)
        [Array]::Sort($names, [StringComparer]::Ordinal)
        $exitCode = 0
        foreach ($name in $names) {
            try {
                $item = Select-KeyNote $notes[$files[$name]].ToArray() $files[$name]
                $status = Use-Attachment @(Find-Attachments $item $name) $name $item['id'] 'list items' ${function:Save-DownloadedKey}
                [Console]::Out.WriteLine("${name}: $status")
            } catch [VaultFailure] {
                [Console]::Out.WriteLine("${name}: not saved: $($_.Exception.Message)")
                $exitCode = 1
            }
        }
        exit $exitCode
    }
}

function Invoke-Keys([string[]]$Rest) {
    $command = 'keys'
    if ($Rest.Count -gt 0 -and (Test-Token $Rest[0] 'get')) {
        $command = 'keys get'
        $Rest = @($Rest | Select-Object -Skip 1)
    }
    $project = ''
    $environment = ''
    $folder = ''
    $noFolder = $false
    for ($i = 0; $i -lt $Rest.Count; $i++) {
        $flag = $Rest[$i]
        if ($flag -cin '-h', '--help', 'help') {
            [Console]::Out.WriteLine($usage)
            exit 0
        }
        if ($command -ceq 'keys get' -and $flag -cin '--folder', '--no-folder') { Exit-Usage 'unknown argument for keys get' }
        if ($flag -cin '--project', '-e', '--folder') {
            $i++
            if ($i -ge $Rest.Count -or $Rest[$i] -cin '', '--project', '-e', '--folder', '--no-folder', '-h', '--help', '--') {
                Exit-Usage "$flag needs a value"
            }
        }
        switch -CaseSensitive ($flag) {
            '--project' {
                if ($project -ne '') { Exit-Usage '--project was given twice' }
                $project = $Rest[$i]
                if ($project -cnotmatch '^[a-z0-9][a-z0-9_-]{0,62}\z') { Exit-Usage 'invalid project' }
            }
            '-e' {
                if ($environment -ne '') { Exit-Usage '-e was given twice' }
                $environment = $Rest[$i]
                if ($environment -cnotmatch '^[a-z0-9][a-z0-9-]{0,62}\z') { Exit-Usage 'invalid environment' }
            }
            '--folder' {
                if ($folder -ne '') { Exit-Usage '--folder was given twice' }
                if ($noFolder) { Exit-Usage '--folder and --no-folder cannot be combined' }
                $folder = $Rest[$i]
            }
            '--no-folder' {
                if ($noFolder) { Exit-Usage '--no-folder was given twice' }
                if ($folder -ne '') { Exit-Usage '--folder and --no-folder cannot be combined' }
                $noFolder = $true
            }
            default { Exit-Usage "unknown argument for $command" }
        }
    }
    $bwCommand = Get-Command bw -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $bwCommand) { Exit-Vault 'bw is not on PATH: install the Bitwarden CLI' }
    $bw = $bwCommand.Path
    if ($command -ceq 'keys get') { Invoke-KeysGet $project $environment }
    $homeDir = if ($IsWindows) { $env:USERPROFILE } else { $env:HOME }
    if ([string]::IsNullOrEmpty($homeDir)) { Exit-Vault 'no home folder' }
    $keyDir = Join-Path $homeDir '.kedgr' 'keys'
    $keys = [Collections.Generic.Dictionary[string,IO.FileInfo]]::new([StringComparer]::Ordinal)
    foreach ($file in (Get-ChildItem -LiteralPath $keyDir -File -Force -ErrorAction SilentlyContinue)) {
        if ($file.Name -cnotmatch '^kedgr\.[a-z0-9][a-z0-9_-]{0,62}\.[a-z0-9][a-z0-9-]{0,62}\.[0-9a-f]{16}\.key\z' -or
            ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (-not $IsWindows -and $file.UnixStat.ItemType -ne 'File')) {
            continue
        }
        $parts = $file.Name.Split('.')
        if (($project -eq '' -or $project -ceq $parts[1]) -and ($environment -eq '' -or $environment -ceq $parts[2])) {
            $keys.Add($file.Name, $file)
        }
    }
    if ($keys.Count -eq 0) { Exit-Vault "no key copies to save in $keyDir" }
    [string[]]$names = @($keys.Keys)
    [Array]::Sort($names, [StringComparer]::Ordinal)
    Use-WorkFolder {
        Require-Unlocked
        if ($folder -eq '') { $folder = 'Kedgr' }
        $folderState = @{Resolved = $false; Id = $null; Error = $null}
        $currentScope = ''
        $exitCode = 0
        foreach ($name in $names) {
            $file = $keys[$name]
            if ($file.Length -ne 32) {
                [Console]::Out.WriteLine("${name}: not saved: not 32 bytes")
                $exitCode = 1
                continue
            }
            $parts = $name.Split('.')
            $scope = "$($parts[1])/$($parts[2])"
            if ($scope -cne $currentScope) {
                $currentScope = $scope
                try {
                    $noteState = Resolve-EnvNote $parts[1] $parts[2]
                } catch [VaultFailure] {
                    $noteState = @{Error = $_.Exception.Message}
                }
            }
            if (-not (Save-Key $file $noteState)) { $exitCode = 1 }
        }
        exit $exitCode
    }
}

# Returns the project as kedgr resolves it for other commands. kedgr's stderr is not redirected, so it passes through.
function Get-KedgrProject([string]$Env) {
    $PSNativeCommandUseErrorActionPreference = $false
    $text = @(& $kedgr context current -e $Env --json) -join "`n"
    $project = $null
    if ($LASTEXITCODE -eq 0) {
        try {
            $project = (ConvertFrom-BwJson 'report the project' $text 'object')['project']['value']
        } catch {
            $project = $null
        }
    }
    if ($project -isnot [string] -or $project -cnotmatch '^[a-z0-9][a-z0-9_-]{0,62}\z') {
        Exit-Vault "kedgr could not choose the project for -e ${Env}: run this from the project folder"
    }
    return $project
}

# Splits a note's fields into those named $Name and the others. This is the one place that decides
# which fields are named $Name: by ordinal comparison, because -ceq and its kin are culture-aware and
# ignore characters such as a soft hyphen. A missing list is empty; anything but a list of objects
# throws.
function Split-Fields([object]$Fields, [string]$Name) {
    if ($null -eq $Fields) { $Fields = @() }
    if ($Fields -isnot [array]) { throw [VaultFailure]::new('bw could not list items (unexpected output)') }
    $named = [Collections.Generic.List[object]]::new()
    $others = [Collections.Generic.List[object]]::new()
    foreach ($field in $Fields) {
        if ($field -isnot [hashtable]) { throw [VaultFailure]::new('bw could not list items (unexpected output)') }
        if ($field['name'] -is [string] -and [string]::Equals($field['name'], $Name, [StringComparison]::Ordinal)) {
            $named.Add($field)
        } else {
            $others.Add($field)
        }
    }
    return @{Named = $named.ToArray(); Others = $others.ToArray()}
}

# Returns the value of the one field of the note named $Name.
function Get-FieldValue([hashtable]$Item, [string]$Name) {
    $note = $Item['name']
    $found = (Split-Fields $Item['fields'] $Name)['Named']
    if ($found.Count -eq 0) { throw [VaultFailure]::new("$Name is not in `"$note`"") }
    if ($found.Count -gt 1) { throw [VaultFailure]::new("`"$note`" has $($found.Count) fields named $Name") }
    $value = $found[0]['value']
    if ($null -eq $value) { return '' }
    if ($value -isnot [string]) { throw [VaultFailure]::new('bw could not list items (unexpected output)') }
    return $value
}

# Refuses an empty value, a line break, and more than Kedgr's api.MaxSecretValue.
function Test-Value([string]$Value, [string]$Label) {
    if ($Value -ceq '') { throw [VaultFailure]::new("$Label is empty") }
    if ($Value.Contains("`r") -or $Value.Contains("`n")) {
        throw [VaultFailure]::new("$Label has a line break: a Compose app cannot take one")
    }
    # Kedgr counts bytes, not characters.
    if ([Text.Encoding]::UTF8.GetByteCount($Value) -gt 65536) {
        throw [VaultFailure]::new("$Label is longer than 65536 bytes")
    }
}

# Parses what kedgr printed as exactly one JSON document. Returns @{Ok = $true; Data = ...}, or
# @{Ok = $false} for anything else.
function ConvertFrom-KedgrJson([string]$Text) {
    try {
        $reader = [Newtonsoft.Json.JsonTextReader]::new([IO.StringReader]::new($Text))
        try {
            $reader.DateParseHandling = [Newtonsoft.Json.DateParseHandling]::None
            $token = [Newtonsoft.Json.Linq.JToken]::ReadFrom($reader)
            if ($reader.Read()) { return @{Ok = $false} }
        } finally {
            $reader.Close()
        }
        return @{Ok = $true; Data = (ConvertFrom-BwToken $token)}
    } catch {
        return @{Ok = $false}
    }
}

# Stops when Kedgr stores $Name: a piped kedgr secret set replaces a stored value without asking.
# Without --manifest-dir, kedgr secret list --json prints the agent's list: an array of objects, each
# with a string name. kedgr's stderr passes through.
function Assert-NotStoredInKedgr([string]$Name, [string]$Env, [string]$Project) {
    $PSNativeCommandUseErrorActionPreference = $false
    $text = @(& $kedgr secret list -e $Env --project $Project --json) -join "`n"
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        # With --json, kedgr prints a failure such as an agent it cannot reach as one object on stdout,
        # with nothing on stderr. Its reason is Kedgr's public text, as its stderr is.
        $failure = ConvertFrom-KedgrJson $text
        if ($failure['Ok'] -and $failure['Data'] -is [hashtable] -and $failure['Data']['reason'] -is [string]) {
            [Console]::Error.WriteLine($failure['Data']['reason'])
        }
        throw [VaultFailure]::new("kedgr secret list failed with exit $code")
    }
    $message = 'kedgr secret list gave unexpected output'
    $parsed = ConvertFrom-KedgrJson $text
    $rows = $parsed['Data']
    if (-not $parsed['Ok'] -or $rows -isnot [array]) { throw [VaultFailure]::new($message) }
    foreach ($row in $rows) {
        if ($row -isnot [hashtable] -or $row['name'] -isnot [string]) { throw [VaultFailure]::new($message) }
    }
    foreach ($row in $rows) {
        if ([string]::Equals($row['name'], $Name, [StringComparison]::Ordinal)) {
            throw [VaultFailure]::new("$Name is already stored in Kedgr: pass --replace to rotate it")
        }
    }
}

# Pipes the value to kedgr secret set. kedgr's output passes through.
function Send-ToKedgr([string]$Name, [string]$Env, [string]$Project, [string]$Registry, [string]$Value) {
    $kargs = @('secret', 'set', $Name, '-e', $Env, '--project', $Project)
    if ($Registry -ne '') { $kargs += '--registry', $Registry }
    $PSNativeCommandUseErrorActionPreference = $false
    # The value goes only to stdin. PowerShell ends it with a newline, which kedgr strips.
    $Value | & $kedgr @kargs | Out-Host
    if ($LASTEXITCODE -ne 0) { throw [VaultFailure]::new("kedgr secret set failed with exit $LASTEXITCODE") }
}

# True when $Token is one of $Choices, compared ordinally: -ceq, -cin and switch -CaseSensitive are
# culture-aware and ignore characters such as a soft hyphen. The secret commands match every flag,
# command and fixed value with it.
function Test-Token([string]$Token, [string[]]$Choices) {
    foreach ($choice in $Choices) {
        if ([string]::Equals($Token, $choice, [StringComparison]::Ordinal)) { return $true }
    }
    return $false
}

function Invoke-SecretFromVault([string[]]$Rest) {
    $name = ''
    $environment = ''
    $registry = ''
    for ($i = 0; $i -lt $Rest.Count; $i++) {
        $flag = $Rest[$i]
        if (Test-Token $flag '-h', '--help', 'help') {
            [Console]::Out.WriteLine($usage)
            exit 0
        }
        if (Test-Token $flag '-e', '--registry') {
            $i++
            # A flag in the value's place means the value is missing.
            if ($i -ge $Rest.Count -or $Rest[$i].Length -eq 0 -or $Rest[$i].StartsWith('-')) {
                Exit-Usage "$flag needs a value"
            }
            if (Test-Token $flag '-e') {
                if ($environment -ne '') { Exit-Usage '-e was given twice' }
                $environment = $Rest[$i]
                if ($environment -cnotmatch '^[a-z0-9][a-z0-9-]{0,62}\z') { Exit-Usage 'invalid environment' }
            } else {
                if ($registry -ne '') { Exit-Usage '--registry was given twice' }
                $registry = $Rest[$i]
            }
            continue
        }
        if ($flag.StartsWith('-') -or $name -ne '') { Exit-Usage 'unknown argument for secret from-vault' }
        # api.CheckSecretName refuses these; TUNNEL_TOKEN gets Kedgr's own text.
        if (Test-Token $flag 'TUNNEL_TOKEN') { Exit-Usage 'TUNNEL_TOKEN is reserved for managed ingress' }
        if ($flag -cnotmatch '^[A-Za-z_][A-Za-z0-9_]*\z') { Exit-Usage 'invalid secret name' }
        $name = $flag
    }
    if ($name -eq '') { Exit-Usage 'expected a secret name' }
    if ($environment -eq '') { Exit-Usage '-e is required' }
    $bwCommand = Get-Command bw -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $bwCommand) { Exit-Vault 'bw is not on PATH: install the Bitwarden CLI' }
    $bw = $bwCommand.Path
    $kedgrCommand = Get-Command kedgr -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $kedgrCommand) { Exit-Vault 'kedgr is not on PATH: install the Kedgr CLI' }
    $kedgr = $kedgrCommand.Path
    $project = Get-KedgrProject $environment
    try {
        Require-Unlocked
        $note = "kedgr $project/$environment secrets"
        $items = @(Find-Items $note)
        switch ($items.Count) {
            0 { throw [VaultFailure]::new("the vault has no item named `"$note`"") }
            1 {
                if (-not (Test-PersonalNote $items[0])) {
                    throw [VaultFailure]::new("the vault item `"$note`" is not a personal Secure Note")
                }
            }
            default { throw [VaultFailure]::new("the vault has $($items.Count) items named `"$note`"") }
        }
        $value = Get-FieldValue $items[0] $name
        Test-Value $value "the vault's value of $name"
        Send-ToKedgr $name $environment $project $registry $value
        exit 0
    } catch [VaultFailure] {
        Exit-Vault $_.Exception.Message
    }
}

# Returns $Bytes random bytes as lowercase hex, or $Bytes characters of A-Za-z0-9, each equally likely.
function New-SecretValue([string]$Format, [int]$Bytes) {
    if ($Format -ceq 'hex') {
        return [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes($Bytes)).ToLowerInvariant()
    }
    return [Security.Cryptography.RandomNumberGenerator]::GetString('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', $Bytes)
}

# Returns piped stdin as UTF-8, less one trailing LF or CRLF, as kedgr secret set reads it.
# At a terminal, it reads one line without echo.
function Read-PastedValue([string]$Name) {
    if ([Console]::IsInputRedirected) {
        # A reader on the raw stream leaves the console code page alone. The decoder throws on bytes
        # that are not UTF-8: replacing them would store other bytes in the vault than kedgr receives.
        # Byte order mark detection is off and the encoding has no preamble, so a leading U+FEFF
        # stays part of the value, as kedgr secret set keeps it.
        $reader = [IO.StreamReader]::new([Console]::OpenStandardInput(), [Text.UTF8Encoding]::new($false, $true), $false)
        try {
            $text = $reader.ReadToEnd()
        } catch [Text.DecoderFallbackException] {
            throw [VaultFailure]::new('the value is not valid UTF-8')
        } finally {
            $reader.Close()
        }
        if ($text.EndsWith("`r`n")) { return $text.Substring(0, $text.Length - 2) }
        if ($text.EndsWith("`n")) { return $text.Substring(0, $text.Length - 1) }
        return $text
    }
    $secure = Read-Host -Prompt "Value of $Name (hidden)" -AsSecureString
    # ConvertFrom-SecureString refuses an empty SecureString, so a bare Enter returns '' here and
    # gets the "no value entered" refusal.
    if ($secure.Length -eq 0) { return '' }
    return ConvertFrom-SecureString -SecureString $secure -AsPlainText
}

# Adds the keys bw edit needs and list leaves out when they are null.
function ConvertTo-EditableItem([hashtable]$Item) {
    foreach ($key in 'organizationId', 'folderId', 'notes', 'login', 'card', 'identity') {
        if (-not $Item.ContainsKey($key)) { $Item[$key] = $null }
    }
    if ($Item['type'] -eq 2 -and $null -eq $Item['secureNote']) { $Item['secureNote'] = [ordered]@{type = 0} }
    return $Item
}

function Invoke-SecretNew([string[]]$Rest) {
    $name = ''
    $environment = ''
    $registry = ''
    $folder = ''
    $noFolder = $false
    $replace = $false
    $paste = $false
    $format = ''
    $bytes = ''
    for ($i = 0; $i -lt $Rest.Count; $i++) {
        $flag = $Rest[$i]
        if (Test-Token $flag '-h', '--help', 'help') {
            [Console]::Out.WriteLine($usage)
            exit 0
        }
        if (Test-Token $flag '-e', '--registry', '--folder', '--format', '--bytes') {
            $i++
            # A flag in the value's place means the value is missing.
            if ($i -ge $Rest.Count -or $Rest[$i].Length -eq 0 -or $Rest[$i].StartsWith('-')) {
                Exit-Usage "$flag needs a value"
            }
            $text = $Rest[$i]
            # $flag is exactly one of the five flags here, so the switch cannot match another.
            switch -CaseSensitive ($flag) {
                '-e' {
                    if ($environment -ne '') { Exit-Usage '-e was given twice' }
                    if ($text -cnotmatch '^[a-z0-9][a-z0-9-]{0,62}\z') { Exit-Usage 'invalid environment' }
                    $environment = $text
                }
                '--registry' {
                    if ($registry -ne '') { Exit-Usage '--registry was given twice' }
                    $registry = $text
                }
                '--folder' {
                    if ($folder -ne '') { Exit-Usage '--folder was given twice' }
                    if ($noFolder) { Exit-Usage '--folder and --no-folder cannot be combined' }
                    $folder = $text
                }
                '--format' {
                    if ($format -ne '') { Exit-Usage '--format was given twice' }
                    if (-not (Test-Token $text 'hex', 'alnum')) { Exit-Usage 'invalid --format: use hex or alnum' }
                    $format = $text
                }
                '--bytes' {
                    if ($bytes -ne '') { Exit-Usage '--bytes was given twice' }
                    if ($text -cnotmatch '^[1-9][0-9]{1,2}\z' -or [int]$text -lt 16 -or [int]$text -gt 256) {
                        Exit-Usage 'invalid --bytes: use 16 to 256'
                    }
                    $bytes = $text
                }
            }
            continue
        }
        if (Test-Token $flag '--no-folder') {
            if ($noFolder) { Exit-Usage '--no-folder was given twice' }
            if ($folder -ne '') { Exit-Usage '--folder and --no-folder cannot be combined' }
            $noFolder = $true
            continue
        }
        if (Test-Token $flag '--replace') {
            if ($replace) { Exit-Usage '--replace was given twice' }
            $replace = $true
            continue
        }
        if (Test-Token $flag '--paste') {
            if ($paste) { Exit-Usage '--paste was given twice' }
            $paste = $true
            continue
        }
        if ($flag.StartsWith('-') -or $name -ne '') { Exit-Usage 'unknown argument for secret new' }
        # api.CheckSecretName refuses these; TUNNEL_TOKEN gets Kedgr's own text.
        if (Test-Token $flag 'TUNNEL_TOKEN') { Exit-Usage 'TUNNEL_TOKEN is reserved for managed ingress' }
        if ($flag -cnotmatch '^[A-Za-z_][A-Za-z0-9_]*\z') { Exit-Usage 'invalid secret name' }
        $name = $flag
    }
    if ($name -eq '') { Exit-Usage 'expected a secret name' }
    if ($environment -eq '') { Exit-Usage '-e is required' }
    if ($paste -and ($format -ne '' -or $bytes -ne '')) { Exit-Usage '--paste cannot be combined with --format or --bytes' }
    $bwCommand = Get-Command bw -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $bwCommand) { Exit-Vault 'bw is not on PATH: install the Bitwarden CLI' }
    $bw = $bwCommand.Path
    $kedgrCommand = Get-Command kedgr -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $kedgrCommand) { Exit-Vault 'kedgr is not on PATH: install the Kedgr CLI' }
    $kedgr = $kedgrCommand.Path
    $project = Get-KedgrProject $environment
    try {
        Require-Unlocked
        # Every check that can refuse comes before the value is made or pasted.
        $note = "kedgr $project/$environment secrets"
        $items = @(Find-Items $note)
        switch ($items.Count) {
            0 {
                if (@(Find-Items $note -Archived).Count -ne 0) {
                    throw [VaultFailure]::new("the vault item `"$note`" is archived: unarchive it, then run this again")
                }
                # Only the lookup here; a missing folder is created after the value checks.
                if ($folder -eq '') { $folder = 'Kedgr' }
                $folderState = @{Resolved = $false; Id = $null; Missing = $false; Error = $null}
                Find-Folder
            }
            1 {
                if (-not (Test-PersonalNote $items[0])) {
                    throw [VaultFailure]::new("the vault item `"$note`" is not a personal Secure Note")
                }
                $split = Split-Fields $items[0]['fields'] $name
                $named = $split['Named']
                if ($named.Count -eq 1) {
                    # Checks the stored value's type.
                    $null = Get-FieldValue $items[0] $name
                    if (-not $replace) { throw [VaultFailure]::new("$name is already in `"$note`": pass --replace to rotate it") }
                }
                if ($named.Count -gt 1) { throw [VaultFailure]::new("`"$note`" has $($named.Count) fields named $name") }
                Assert-BwId 'update the note' $items[0]['id']
            }
            default { throw [VaultFailure]::new("the vault has $($items.Count) items named `"$note`"") }
        }
        if (-not $replace) { Assert-NotStoredInKedgr $name $environment $project }
        if ($paste) {
            $value = Read-PastedValue $name
        } else {
            $format = if ($format -eq '') { 'hex' } else { $format }
            $value = New-SecretValue $format $(if ($bytes -eq '') { 32 } else { [int]$bytes })
        }
        if ($value -ceq '') { throw [VaultFailure]::new('no value entered') }
        Test-Value $value 'the value'
        $field = [ordered]@{name = $name; value = $value; type = 1}
        if ($items.Count -eq 1) {
            $item = ConvertTo-EditableItem $items[0]
            $item['fields'] = @($split['Others']) + @($field)
            $json = ConvertTo-Json -InputObject $item -Depth 10 -Compress
            $encoded = Invoke-Bw 'encode the request' @('encode') $json
            $json = $null
            if ([string]::IsNullOrEmpty($encoded)) {
                throw [VaultFailure]::new('bw could not encode the request (unexpected output)')
            }
            $text = Invoke-Bw 'update the note' @('edit', 'item', $items[0]['id']) $encoded
            $response = ConvertFrom-BwJson 'update the note' $text 'object'
            if ($response['id'] -isnot [string]) { throw [VaultFailure]::new('bw could not update the note (unexpected output)') }
        } else {
            $response = New-Note $note "Copies of the secrets of the Kedgr environment $project/$environment, one hidden field per secret, named after the Kedgr secret. Change a value here first, then store it in Kedgr." @($field)
        }
        # The read-back skips entries that are not objects, as the sh script's does.
        $kept = @(if ($response['fields'] -is [array]) {
            (Split-Fields @($response['fields'] | Where-Object { $_ -is [hashtable] }) $name)['Named']
        })
        if ($kept.Count -ne 1 -or $kept[0]['value'] -isnot [string] -or -not [string]::Equals($kept[0]['value'], $value, [StringComparison]::Ordinal)) {
            throw [VaultFailure]::new("the vault did not keep the new value of ${name}: Kedgr was not changed")
        }
        [Console]::Out.WriteLine("vault: saved $name in `"$note`"")
        try {
            Send-ToKedgr $name $environment $project $registry $value
        } catch [VaultFailure] {
            throw [VaultFailure]::new("$($_.Exception.Message): the vault keeps the new value of $name. Fix the cause, then run secret from-vault for $name with the same -e and --registry.")
        }
        exit 0
    } catch [VaultFailure] {
        Exit-Vault $_.Exception.Message
    }
}

# The script can run in the caller's PowerShell process. Restore its settings
# even when help or a usage error exits early.
$saved = @{}
$oldOut = [Console]::OutputEncoding
try {
    foreach ($name in 'BW_CLEANEXIT', 'BW_RESPONSE', 'BW_RAW', 'BW_PRETTY', 'BW_QUIET') {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name)
        # PowerShell can bind $null to an empty string, which newer .NET keeps.
        [Environment]::SetEnvironmentVariable($name, [NullString]::Value)
    }
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $OutputEncoding = [Text.UTF8Encoding]::new($false)

    if ($args.Count -eq 0 -or $args[0] -ceq '') { Exit-Usage 'expected a command' }
    if ($args[0] -cin '-h', '--help', 'help') {
        [Console]::Out.WriteLine($usage)
        exit 0
    }
    if ($args[0] -ceq 'keys') { Invoke-Keys @($args | Select-Object -Skip 1) }
    if (Test-Token $args[0] 'secret') {
        $command = if ($args.Count -gt 1) { $args[1] } else { '' }
        if (Test-Token $command '-h', '--help', 'help') {
            [Console]::Out.WriteLine($usage)
            exit 0
        }
        if (Test-Token $command 'new') { Invoke-SecretNew @($args | Select-Object -Skip 2) }
        if (Test-Token $command 'from-vault') { Invoke-SecretFromVault @($args | Select-Object -Skip 2) }
        if ($command.Length -eq 0) { Exit-Usage 'expected a secret command' }
        Exit-Usage 'unknown secret command'
    }
    Exit-Usage 'unknown command'
}
finally {
    foreach ($name in $saved.Keys) {
        if ($null -eq $saved[$name]) {
            [Environment]::SetEnvironmentVariable($name, [NullString]::Value)
        } else {
            [Environment]::SetEnvironmentVariable($name, $saved[$name])
        }
    }
    [Console]::OutputEncoding = $oldOut
}
