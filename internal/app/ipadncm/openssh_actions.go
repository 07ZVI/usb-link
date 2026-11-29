package ipadncm

func opensshDesktopAction(action string) bool {
	switch action {
	case "openssh-refresh", "openssh-start", "openssh-stop", "openssh-automatic", "openssh-manual", "openssh-install-online", "openssh-install-download", "openssh-install-offline", "openssh-import", "openssh-delete", "openssh-lock-usb", "openssh-unlock-usb", "openssh-decide":
		return true
	}
	return false
}
