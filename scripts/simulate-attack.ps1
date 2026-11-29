<#
  Optional: generate your OWN failed logons against the honeypot to validate the
  pipeline end-to-end before real attackers arrive (or to trigger the rules on demand).
  Run from your own Windows machine. Only target YOUR honeypot.

  Usage:  .\simulate-attack.ps1 -Target <honeypot-public-ip> -Attempts 15
#>
param(
  [Parameter(Mandatory)] [string] $Target,
  [int] $Attempts = 15
)
$users = @('administrator','admin','user','test','guest','backup','sql','scanner')
for ($i = 1; $i -le $Attempts; $i++) {
  $u = $users | Get-Random
  $pw = ConvertTo-SecureString ("Wrong-" + (Get-Random)) -AsPlainText -Force
  $cred = New-Object System.Management.Automation.PSCredential("$Target\$u", $pw)
  try {
    New-PSDrive -Name "hp$i" -PSProvider FileSystem -Root "\\$Target\C$" -Credential $cred -ErrorAction Stop | Out-Null
  } catch { Write-Host "[$i/$Attempts] failed logon as '$u' (expected)" }
}
Write-Host "Done. Events appear in SecurityEvent (EventID 4625) within ~5-10 minutes."
