package connectioninstall

import "strings"

const smbAccountMarker = "USB Link SMB-only account / v1"

func validSMBAccountCreation(sid, id string) bool {
	if id == "" {
		return sid != ""
	}
	return len(id) == 32 && strings.Trim(id, "0123456789abcdef") == ""
}

func smbAccountCreationComment(id string) string { return smbAccountMarker + " / " + id }

func matchesPendingSMBAccount(id, comment string, disabled bool) bool {
	return disabled && validSMBAccountCreation("", id) && comment == smbAccountCreationComment(id)
}

func matchesPinnedSMBAccount(sid, id, observedSID, comment string, disabled bool) bool {
	return sid != "" && sid == observedSID && (comment == smbAccountMarker || matchesPendingSMBAccount(id, comment, disabled))
}
