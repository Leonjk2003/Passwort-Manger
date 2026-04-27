# ============================================================
#  PasswortManager.ps1
#  Einfacher Passwort-Manager mit verschlüsselter Speicherung
#  Ausführen: Rechtsklick → "Mit PowerShell ausführen"
#  Oder: powershell -ExecutionPolicy Bypass -File PasswortManager.ps1
# ============================================================

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# ── Konfiguration ────────────────────────────────────────────
$script:DataFile   = Join-Path $env:APPDATA "PasswortManager\vault.dat"
$script:KeyFile    = Join-Path $env:APPDATA "PasswortManager\vault.key"
$script:Passwords  = @()

# ── Farben & Schriften ───────────────────────────────────────
$BG        = [System.Drawing.Color]::FromArgb(18, 18, 30)
$PANEL     = [System.Drawing.Color]::FromArgb(28, 28, 45)
$ACCENT    = [System.Drawing.Color]::FromArgb(99, 102, 241)
$ACCENT2   = [System.Drawing.Color]::FromArgb(139, 92, 246)
$TEXT      = [System.Drawing.Color]::FromArgb(230, 230, 255)
$SUBTEXT   = [System.Drawing.Color]::FromArgb(140, 140, 180)
$GREEN     = [System.Drawing.Color]::FromArgb(52, 211, 153)
$RED       = [System.Drawing.Color]::FromArgb(248, 113, 113)
$YELLOW    = [System.Drawing.Color]::FromArgb(251, 191, 36)
$BORDER    = [System.Drawing.Color]::FromArgb(55, 55, 80)

$FontMain  = New-Object System.Drawing.Font("Segoe UI", 10)
$FontBold  = New-Object System.Drawing.Font("Segoe UI Semibold", 10)
$FontLarge = New-Object System.Drawing.Font("Segoe UI Semibold", 13)
$FontSmall = New-Object System.Drawing.Font("Segoe UI", 8.5)
$FontMono  = New-Object System.Drawing.Font("Consolas", 10)

# ── Hilfsfunktionen Verschlüsselung ─────────────────────────
function Get-OrCreateKey {
    $dir = Split-Path $script:KeyFile
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    if (-not (Test-Path $script:KeyFile)) {
        $key = New-Object byte[] 32
        [System.Security.Cryptography.RNGCryptoServiceProvider]::Create().GetBytes($key)
        $key | Set-Content $script:KeyFile -Encoding Byte
    }
    return [byte[]](Get-Content $script:KeyFile -Encoding Byte -Raw)
}

function Protect-String([string]$text) {
    $key    = Get-OrCreateKey
    $aes    = [System.Security.Cryptography.Aes]::Create()
    $aes.Key = $key
    $aes.GenerateIV()
    $enc    = $aes.CreateEncryptor()
    $bytes  = [System.Text.Encoding]::UTF8.GetBytes($text)
    $cipher = $enc.TransformFinalBlock($bytes, 0, $bytes.Length)
    $result = $aes.IV + $cipher
    return [Convert]::ToBase64String($result)
}

function Unprotect-String([string]$b64) {
    try {
        $key   = Get-OrCreateKey
        $data  = [Convert]::FromBase64String($b64)
        $iv    = $data[0..15]
        $cipher= $data[16..($data.Length-1)]
        $aes   = [System.Security.Cryptography.Aes]::Create()
        $aes.Key = $key
        $aes.IV  = $iv
        $dec   = $aes.CreateDecryptor()
        $plain = $dec.TransformFinalBlock($cipher, 0, $cipher.Length)
        return [System.Text.Encoding]::UTF8.GetString($plain)
    } catch { return "" }
}

# ── Datei laden / speichern ──────────────────────────────────
function Load-Passwords {
    $script:Passwords = @()
    if (Test-Path $script:DataFile) {
        try {
            $raw = Get-Content $script:DataFile -Raw | ConvertFrom-Json
            foreach ($item in $raw) {
                $script:Passwords += [PSCustomObject]@{
                    ID       = $item.ID
                    Service  = $item.Service
                    Username = $item.Username
                    Password = Unprotect-String $item.Password
                    Note     = $item.Note
                    Created  = $item.Created
                }
            }
        } catch { }
    }
}

function Save-Passwords {
    $dir = Split-Path $script:DataFile
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    $toSave = $script:Passwords | ForEach-Object {
        [PSCustomObject]@{
            ID       = $_.ID
            Service  = $_.Service
            Username = $_.Username
            Password = Protect-String $_.Password
            Note     = $_.Note
            Created  = $_.Created
        }
    }
    $toSave | ConvertTo-Json -Depth 5 | Set-Content $script:DataFile -Encoding UTF8
}

# ── Passwort-Stärke berechnen ────────────────────────────────
function Get-PasswordStrength([string]$pw) {
    $score = 0
    if ($pw.Length -ge 8)  { $score++ }
    if ($pw.Length -ge 12) { $score++ }
    if ($pw -cmatch '[A-Z]') { $score++ }
    if ($pw -cmatch '[a-z]') { $score++ }
    if ($pw -match '\d')     { $score++ }
    if ($pw -match '[^a-zA-Z0-9]') { $score++ }
    return $score
}

# ── Passwort generieren ──────────────────────────────────────
function New-RandomPassword([int]$length = 16, [bool]$symbols = $true) {
    $chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
    if ($symbols) { $chars += '!@#$%^&*()-_=+[]{}' }
    $rng = [System.Security.Cryptography.RNGCryptoServiceProvider]::Create()
    $result = ''
    for ($i = 0; $i -lt $length; $i++) {
        $b = New-Object byte[] 1
        $rng.GetBytes($b)
        $result += $chars[$b[0] % $chars.Length]
    }
    return $result
}

# ── Hilfsfunktion: Styled Button ─────────────────────────────
function New-StyledButton($text, $x, $y, $w, $h, $color) {
    $btn = New-Object System.Windows.Forms.Button
    $btn.Text      = $text
    $btn.Location  = New-Object System.Drawing.Point($x, $y)
    $btn.Size      = New-Object System.Drawing.Size($w, $h)
    $btn.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $btn.FlatAppearance.BorderSize = 0
    $btn.FlatAppearance.MouseOverBackColor = [System.Drawing.Color]::FromArgb(
        [Math]::Min(255, $color.R + 20),
        [Math]::Min(255, $color.G + 20),
        [Math]::Min(255, $color.B + 20))
    $btn.BackColor  = $color
    $btn.ForeColor  = $TEXT
    $btn.Font       = $FontBold
    $btn.Cursor     = [System.Windows.Forms.Cursors]::Hand
    return $btn
}

function New-StyledTextBox($x, $y, $w, $h, $placeholder = "") {
    $tb = New-Object System.Windows.Forms.TextBox
    $tb.Location  = New-Object System.Drawing.Point($x, $y)
    $tb.Size      = New-Object System.Drawing.Size($w, $h)
    $tb.BackColor = [System.Drawing.Color]::FromArgb(38, 38, 60)
    $tb.ForeColor = $TEXT
    $tb.Font      = $FontMain
    $tb.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
    return $tb
}

# ════════════════════════════════════════════════════════════
#  DIALOG: Eintrag hinzufügen / bearbeiten
# ════════════════════════════════════════════════════════════
function Show-EntryDialog([PSCustomObject]$entry = $null) {
    $isEdit = $null -ne $entry

    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text            = if ($isEdit) { "Eintrag bearbeiten" } else { "Neuen Eintrag anlegen" }
    $dlg.Size            = New-Object System.Drawing.Size(460, 420)
    $dlg.StartPosition   = "CenterParent"
    $dlg.BackColor       = $BG
    $dlg.ForeColor       = $TEXT
    $dlg.Font            = $FontMain
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox     = $false
    $dlg.MinimizeBox     = $false

    # Labels & Felder
    $labels = @("Dienst / Website:", "Benutzername:", "Passwort:", "Notiz:")
    $tops   = @(20, 80, 140, 260)
    $controls = @()

    foreach ($i in 0..3) {
        $lbl = New-Object System.Windows.Forms.Label
        $lbl.Text     = $labels[$i]
        $lbl.Location = New-Object System.Drawing.Point(20, $tops[$i])
        $lbl.Size     = New-Object System.Drawing.Size(400, 20)
        $lbl.ForeColor= $SUBTEXT
        $dlg.Controls.Add($lbl)

        if ($i -eq 3) {
            # Mehrzeiliges Notizfeld
            $tb = New-Object System.Windows.Forms.TextBox
            $tb.Location  = New-Object System.Drawing.Point(20, ($tops[$i]+22))
            $tb.Size      = New-Object System.Drawing.Size(410, 65)
            $tb.Multiline = $true
            $tb.BackColor = [System.Drawing.Color]::FromArgb(38, 38, 60)
            $tb.ForeColor = $TEXT
            $tb.Font      = $FontMain
            $tb.BorderStyle = "FixedSingle"
            $dlg.Controls.Add($tb)
            $controls += $tb
        } else {
            $tb = New-StyledTextBox 20 ($tops[$i]+22) 310 26
            if ($i -eq 2) {
                $tb.PasswordChar = '●'
                $tb.Font = $FontMono
            }
            $dlg.Controls.Add($tb)
            $controls += $tb
        }
    }

    # Passwort anzeigen Toggle
    $chkShow = New-Object System.Windows.Forms.CheckBox
    $chkShow.Text     = "Anzeigen"
    $chkShow.Location = New-Object System.Drawing.Point(340, 164)
    $chkShow.Size     = New-Object System.Drawing.Size(90, 22)
    $chkShow.ForeColor= $SUBTEXT
    $chkShow.FlatStyle= "Flat"
    $chkShow.Add_CheckedChanged({
        $controls[2].PasswordChar = if ($chkShow.Checked) { [char]0 } else { '●' }
    })
    $dlg.Controls.Add($chkShow)

    # Passwort generieren Button
    $btnGen = New-StyledButton "🔀 Generieren" 20 200 150 28 ([System.Drawing.Color]::FromArgb(55,55,90))
    $btnGen.Add_Click({
        $controls[2].Text = New-RandomPassword 16 $true
        $controls[2].PasswordChar = [char]0
        $chkShow.Checked = $true
    })
    $dlg.Controls.Add($btnGen)

    # Stärke-Anzeige
    $lblStrength = New-Object System.Windows.Forms.Label
    $lblStrength.Location = New-Object System.Drawing.Point(180, 205)
    $lblStrength.Size     = New-Object System.Drawing.Size(250, 20)
    $lblStrength.Font     = $FontSmall
    $dlg.Controls.Add($lblStrength)

    $controls[2].Add_TextChanged({
        $score = Get-PasswordStrength $controls[2].Text
        $texts  = @("", "Sehr schwach", "Schwach", "Mittel", "Gut", "Stark", "Sehr stark")
        $colors = @($SUBTEXT, $RED, $RED, $YELLOW, $YELLOW, $GREEN, $GREEN)
        $lblStrength.Text      = if ($controls[2].Text) { "Stärke: $($texts[$score])" } else { "" }
        $lblStrength.ForeColor = if ($controls[2].Text) { $colors[$score] } else { $SUBTEXT }
    })

    # Vorhandene Daten einsetzen
    if ($isEdit) {
        $controls[0].Text = $entry.Service
        $controls[1].Text = $entry.Username
        $controls[2].Text = $entry.Password
        $controls[3].Text = $entry.Note
    }

    # Buttons
    $btnSave   = New-StyledButton "💾 Speichern" 20 350 140 34 $ACCENT
    $btnCancel = New-StyledButton "Abbrechen"    175 350 120 34 ([System.Drawing.Color]::FromArgb(55,55,90))

    $btnSave.Add_Click({
        if (-not $controls[0].Text.Trim()) {
            [System.Windows.Forms.MessageBox]::Show("Bitte Dienst / Website angeben.", "Pflichtfeld", "OK", "Warning") | Out-Null
            return
        }
        $dlg.Tag = [PSCustomObject]@{
            ID       = if ($isEdit) { $entry.ID } else { [guid]::NewGuid().ToString() }
            Service  = $controls[0].Text.Trim()
            Username = $controls[1].Text.Trim()
            Password = $controls[2].Text
            Note     = $controls[3].Text.Trim()
            Created  = if ($isEdit) { $entry.Created } else { (Get-Date).ToString("dd.MM.yyyy HH:mm") }
        }
        $dlg.DialogResult = "OK"
        $dlg.Close()
    })
    $btnCancel.Add_Click({ $dlg.DialogResult = "Cancel"; $dlg.Close() })

    $dlg.Controls.AddRange(@($btnSave, $btnCancel))
    $result = $dlg.ShowDialog()
    return if ($result -eq "OK") { $dlg.Tag } else { $null }
}

# ════════════════════════════════════════════════════════════
#  HAUPTFENSTER
# ════════════════════════════════════════════════════════════
Load-Passwords

$form = New-Object System.Windows.Forms.Form
$form.Text            = "🔐  PasswortManager"
$form.Size            = New-Object System.Drawing.Size(860, 620)
$form.StartPosition   = "CenterScreen"
$form.BackColor       = $BG
$form.ForeColor       = $TEXT
$form.Font            = $FontMain
$form.MinimumSize     = New-Object System.Drawing.Size(700, 500)

# ── Header ───────────────────────────────────────────────────
$pnlHeader = New-Object System.Windows.Forms.Panel
$pnlHeader.Dock      = "Top"
$pnlHeader.Height    = 64
$pnlHeader.BackColor = $PANEL
$form.Controls.Add($pnlHeader)

$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text      = "🔐  PasswortManager"
$lblTitle.Location  = New-Object System.Drawing.Point(20, 18)
$lblTitle.Size      = New-Object System.Drawing.Size(300, 30)
$lblTitle.Font      = $FontLarge
$lblTitle.ForeColor = $TEXT
$pnlHeader.Controls.Add($lblTitle)

$lblCount = New-Object System.Windows.Forms.Label
$lblCount.Location  = New-Object System.Drawing.Point(320, 22)
$lblCount.Size      = New-Object System.Drawing.Size(200, 22)
$lblCount.Font      = $FontSmall
$lblCount.ForeColor = $SUBTEXT
$pnlHeader.Controls.Add($lblCount)

# ── Toolbar ──────────────────────────────────────────────────
$pnlToolbar = New-Object System.Windows.Forms.Panel
$pnlToolbar.Dock      = "Top"
$pnlToolbar.Height    = 52
$pnlToolbar.BackColor = [System.Drawing.Color]::FromArgb(23, 23, 38)
$form.Controls.Add($pnlToolbar)

$btnAdd = New-StyledButton "➕  Neu" 12 10 110 32 $ACCENT
$pnlToolbar.Controls.Add($btnAdd)

$btnEdit = New-StyledButton "✏️  Bearbeiten" 132 10 130 32 ([System.Drawing.Color]::FromArgb(55,65,100))
$pnlToolbar.Controls.Add($btnEdit)

$btnDelete = New-StyledButton "🗑️  Löschen" 272 10 110 32 ([System.Drawing.Color]::FromArgb(120,40,40))
$pnlToolbar.Controls.Add($btnDelete)

$btnCopyPw = New-StyledButton "📋  PW kopieren" 392 10 140 32 ([System.Drawing.Color]::FromArgb(40,80,80))
$pnlToolbar.Controls.Add($btnCopyPw)

$btnCopyUser = New-StyledButton "👤  User kopieren" 542 10 145 32 ([System.Drawing.Color]::FromArgb(40,60,80))
$pnlToolbar.Controls.Add($btnCopyUser)

# Suchfeld
$lblSearch = New-Object System.Windows.Forms.Label
$lblSearch.Text     = "🔍"
$lblSearch.Location = New-Object System.Drawing.Point(710, 16)
$lblSearch.Size     = New-Object System.Drawing.Size(22, 22)
$pnlToolbar.Controls.Add($lblSearch)

$txtSearch = New-StyledTextBox 735 12 100 28
$txtSearch.Font = $FontSmall
$pnlToolbar.Controls.Add($txtSearch)

# ── ListView ─────────────────────────────────────────────────
$listView = New-Object System.Windows.Forms.ListView
$listView.Dock          = "Fill"
$listView.View          = "Details"
$listView.FullRowSelect = $true
$listView.GridLines     = $false
$listView.BackColor     = $PANEL
$listView.ForeColor     = $TEXT
$listView.Font          = $FontMain
$listView.BorderStyle   = "None"
$listView.HeaderStyle   = "Nonclickable"
$listView.MultiSelect   = $false

$cols = @("Dienst / Website", "Benutzername", "Passwort", "Notiz", "Erstellt")
$widths = @(200, 180, 130, 220, 120)
for ($i = 0; $i -lt $cols.Count; $i++) {
    $col = $listView.Columns.Add($cols[$i], $widths[$i])
}
$form.Controls.Add($listView)

# ── Statusleiste ─────────────────────────────────────────────
$statusBar = New-Object System.Windows.Forms.Panel
$statusBar.Dock      = "Bottom"
$statusBar.Height    = 28
$statusBar.BackColor = [System.Drawing.Color]::FromArgb(23, 23, 38)
$form.Controls.Add($statusBar)

$lblStatus = New-Object System.Windows.Forms.Label
$lblStatus.Location  = New-Object System.Drawing.Point(12, 6)
$lblStatus.Size      = New-Object System.Drawing.Size(600, 18)
$lblStatus.Font      = $FontSmall
$lblStatus.ForeColor = $SUBTEXT
$statusBar.Controls.Add($lblStatus)

$lblFile = New-Object System.Windows.Forms.Label
$lblFile.Location  = New-Object System.Drawing.Point(0, 6)
$lblFile.Size      = New-Object System.Drawing.Size(840, 18)
$lblFile.Font      = $FontSmall
$lblFile.ForeColor = [System.Drawing.Color]::FromArgb(60,60,90)
$lblFile.TextAlign = "MiddleRight"
$lblFile.Text      = "📁  $script:DataFile"
$statusBar.Controls.Add($lblFile)

# ── Statusmeldung setzen ─────────────────────────────────────
function Set-Status([string]$msg, [System.Drawing.Color]$color = $GREEN) {
    $lblStatus.Text      = $msg
    $lblStatus.ForeColor = $color
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 3000
    $timer.Add_Tick({ $lblStatus.Text = ""; $timer.Stop() })
    $timer.Start()
}

# ── ListView befüllen ────────────────────────────────────────
function Refresh-List([string]$filter = "") {
    $listView.Items.Clear()
    $count = 0
    foreach ($p in $script:Passwords) {
        $show = -not $filter -or
                $p.Service  -like "*$filter*" -or
                $p.Username -like "*$filter*" -or
                $p.Note     -like "*$filter*"
        if (-not $show) { continue }

        $item = New-Object System.Windows.Forms.ListViewItem($p.Service)
        $item.SubItems.Add($p.Username) | Out-Null
        $item.SubItems.Add("••••••••") | Out-Null
        $item.SubItems.Add($p.Note)    | Out-Null
        $item.SubItems.Add($p.Created) | Out-Null
        $item.Tag = $p.ID

        # Alternating row colors
        $item.BackColor = if ($count % 2 -eq 0) {
            [System.Drawing.Color]::FromArgb(28,28,45)
        } else {
            [System.Drawing.Color]::FromArgb(33,33,52)
        }
        $item.ForeColor = $TEXT
        $listView.Items.Add($item) | Out-Null
        $count++
    }
    $total = $script:Passwords.Count
    $lblCount.Text = if ($filter) { "$count von $total Einträgen" } else { "$total Einträge" }
}

function Get-SelectedEntry {
    if ($listView.SelectedItems.Count -eq 0) { return $null }
    $id = $listView.SelectedItems[0].Tag
    return $script:Passwords | Where-Object { $_.ID -eq $id }
}

# ── Events ───────────────────────────────────────────────────
$btnAdd.Add_Click({
    $result = Show-EntryDialog
    if ($result) {
        $script:Passwords += $result
        Save-Passwords
        Refresh-List $txtSearch.Text
        Set-Status "✅  Eintrag '$($result.Service)' gespeichert."
    }
})

$btnEdit.Add_Click({
    $entry = Get-SelectedEntry
    if (-not $entry) { Set-Status "⚠️  Bitte zuerst einen Eintrag auswählen." $YELLOW; return }
    $result = Show-EntryDialog $entry
    if ($result) {
        $script:Passwords = $script:Passwords | Where-Object { $_.ID -ne $result.ID }
        $script:Passwords += $result
        Save-Passwords
        Refresh-List $txtSearch.Text
        Set-Status "✅  Eintrag '$($result.Service)' aktualisiert."
    }
})

$listView.Add_DoubleClick({
    $entry = Get-SelectedEntry
    if (-not $entry) { return }
    $result = Show-EntryDialog $entry
    if ($result) {
        $script:Passwords = $script:Passwords | Where-Object { $_.ID -ne $result.ID }
        $script:Passwords += $result
        Save-Passwords
        Refresh-List $txtSearch.Text
        Set-Status "✅  Eintrag '$($result.Service)' aktualisiert."
    }
})

$btnDelete.Add_Click({
    $entry = Get-SelectedEntry
    if (-not $entry) { Set-Status "⚠️  Bitte zuerst einen Eintrag auswählen." $YELLOW; return }
    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Eintrag '$($entry.Service)' wirklich löschen?",
        "Löschen bestätigen",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )
    if ($confirm -eq "Yes") {
        $script:Passwords = $script:Passwords | Where-Object { $_.ID -ne $entry.ID }
        Save-Passwords
        Refresh-List $txtSearch.Text
        Set-Status "🗑️  Eintrag gelöscht." $RED
    }
})

$btnCopyPw.Add_Click({
    $entry = Get-SelectedEntry
    if (-not $entry) { Set-Status "⚠️  Bitte zuerst einen Eintrag auswählen." $YELLOW; return }
    [System.Windows.Forms.Clipboard]::SetText($entry.Password)
    Set-Status "📋  Passwort für '$($entry.Service)' kopiert! Wird in 15 Sek. gelöscht..."
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 15000
    $timer.Add_Tick({
        try { [System.Windows.Forms.Clipboard]::Clear() } catch {}
        $timer.Stop()
    })
    $timer.Start()
})

$btnCopyUser.Add_Click({
    $entry = Get-SelectedEntry
    if (-not $entry) { Set-Status "⚠️  Bitte zuerst einen Eintrag auswählen." $YELLOW; return }
    [System.Windows.Forms.Clipboard]::SetText($entry.Username)
    Set-Status "👤  Benutzername für '$($entry.Service)' kopiert."
})

$txtSearch.Add_TextChanged({ Refresh-List $txtSearch.Text })

# Tastatur-Shortcuts
$form.Add_KeyDown({
    param($s, $e)
    if ($e.Control -and $e.KeyCode -eq "N") { $btnAdd.PerformClick() }
    if ($e.KeyCode -eq "Delete" -and $listView.Focused) { $btnDelete.PerformClick() }
    if ($e.Control -and $e.KeyCode -eq "C" -and $listView.Focused) { $btnCopyPw.PerformClick() }
    if ($e.Control -and $e.KeyCode -eq "F") { $txtSearch.Focus() }
})
$form.KeyPreview = $true

# ── Start ─────────────────────────────────────────────────────
Refresh-List
[System.Windows.Forms.Application]::Run($form)
