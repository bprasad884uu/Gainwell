# Detect OS type: "WinNT" = Workstation, "LanmanNT" = Domain Controller, "ServerNT" = Server
$OSType = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions").ProductType

if ($OSType -eq "WinNT") {
	# Find built-in Administrator account (RID 500)
	$AdminUser = Get-LocalUser | Where-Object { $_.SID -like "S-1-5-21-*-500" } | Select-Object -ExpandProperty Name

	# Desired admin name for client OS
	$WinOSAdmin = "gcpladmusr"
	#$ServerOSAdmin = "gcpladmwusr"

	if ($AdminUser) {
		try {
			if ($AdminUser -ne $WinOSAdmin) {
				Rename-LocalUser -Name $AdminUser -NewName "$WinOSAdmin"
				Write-Host "Administrator account renamed!"
			} else {
				#Write-Host "Administrator account already named '$WinOSAdmin'. No changes made."
			}
		} catch {
			Write-Host "Error: Unable to rename Administrator account. $_"
		}
	} else {
		Write-Host "Administrator account not found!"
	}

	# AES Decryption Script

	# Input the encrypted text
	$EncryptedText = "wn/JFwiORmD65G7rmlOIBw=="
	#$EncryptedText = $args[0]
	# Desired full name
	$desiredFullName = "Gainwell Administrator"

	# The encryption key is embedded in Updater.exe and is not stored in this script.
	$UpdaterExe = Join-Path $env:windir "System32\Acceleron\Updater\Updater.exe"
	if (-not (Test-Path -LiteralPath $UpdaterExe)) {
		Write-Error "Updater.exe not found: $UpdaterExe. Password was not changed."
		exit 1
	}

	# Check if the Administrator account is already active
	$adminUser = Get-LocalUser -Name $WinOSAdmin
	if ($adminUser.Enabled -eq $false) {
		# Activate the Administrator account if it's not already active
		Enable-LocalUser -Name $WinOSAdmin
		Write-Host "Administrator Account Activated."
	} else {
		#Write-Host "Administrator Account is already active."
	}

	# Check if the full name is correct
	if ($adminUser.FullName -ne $desiredFullName) {
		# Update the full name if it doesn't match
		Set-LocalUser -Name $WinOSAdmin -FullName $desiredFullName
		Write-Host "Full name has been updated for the Administrator account."
	} else {
		#Write-Host "Full name is already set to '$desiredFullName'."
	}

	# Set the new password: Updater.exe decrypts the value and sets the password (nothing is printed).
	try {
		$proc = Start-Process -FilePath $UpdaterExe -ArgumentList @("setadminpass", $WinOSAdmin, $EncryptedText) -Wait -PassThru -WindowStyle Hidden -ErrorAction Stop
		if ($proc.ExitCode -ne 0) { throw "Updater.exe exited with code $($proc.ExitCode). See Updater.log." }
		Write-Host "Password has been updated for Administrator account."
	} catch {
		Write-Error "Failed to set the password: $($_.Exception.Message)"
		exit 1
	}
} else {
    Write-Host "Non-client OS detected. Rename skipped."
}
