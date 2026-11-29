package connectioninstall

import (
	"strings"
	"testing"
)

func TestInterruptedSMBAccountCreationRecognizesOnlyItsDisabledAccount(t *testing.T) {
	id := strings.Repeat("a", 32)
	comment := smbAccountCreationComment(id)
	if !matchesPendingSMBAccount(id, comment, true) {
		t.Fatal("an interrupted creation could not be resumed")
	}
	if matchesPendingSMBAccount(id, comment, false) || matchesPendingSMBAccount(id, smbAccountMarker, true) || matchesPendingSMBAccount(strings.Repeat("b", 32), comment, true) || matchesPendingSMBAccount("", smbAccountCreationComment(""), true) {
		t.Fatal("pending creation accepted an enabled, foreign, or unproven account")
	}
}

func TestPinnedSMBAccountRetainsLegacyMarkerCompatibility(t *testing.T) {
	sid := "S-1-5-21-1-2-3-1001"
	id := strings.Repeat("a", 32)
	for _, creationID := range []string{"", id} {
		if !validSMBAccountCreation(sid, creationID) || !matchesPinnedSMBAccount(sid, creationID, sid, smbAccountMarker, false) {
			t.Fatal("completed account cannot use the stable marker")
		}
	}
	if matchesPinnedSMBAccount(sid, id, sid+"0", smbAccountMarker, false) || matchesPinnedSMBAccount("", id, "", smbAccountMarker, false) || matchesPinnedSMBAccount(sid, "", sid, smbAccountCreationComment(id), true) {
		t.Fatal("a different SID or an unrecorded marker passed ownership checks")
	}
}
