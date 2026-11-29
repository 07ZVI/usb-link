package usbgateway

import "testing"

func TestSSHPolicyOnlyPermitsExactIPv4Interface(t *testing.T) {
	const path = `C:\Windows\System32\OpenSSH\sshd.exe`
	block := sshBlockPolicy(path)
	for i, spec := range block {
		if spec.Layer != applicationLayers[1+2*i] || spec.Permit || spec.LUID != 0 || spec.Application != path {
			t.Fatalf("invalid default block: %#v", spec)
		}
		if w, err := sshLockWeight(spec); w != 200 || err != nil {
			t.Fatalf("block weight %d: %v", w, err)
		}
	}
	permit := sshPermitPolicy(path, 123, 456)
	if permit.Layer != applicationLayers[1] || permit.LUID != 123 || permit.sshLock.arrival != 456 ||
		permit.InterfaceField != localInterface || !permit.Permit || permit.Application != path {
		t.Fatalf("invalid scoped permit: %#v", permit)
	}
	if w, err := sshLockWeight(permit); w != 300 || err != nil {
		t.Fatalf("permit weight %d: %v", w, err)
	}
	reauth := sshReauthPermitPolicy(path, 123)
	if reauth.Layer != applicationLayers[1] || reauth.LUID != 123 || reauth.sshLock.arrival != 0 ||
		reauth.InterfaceField != localInterface || !reauth.Permit || !reauth.sshLock.reauth || reauth.Application != path {
		t.Fatalf("invalid reauth permit: %#v", reauth)
	}
	if w, err := sshLockWeight(reauth); w != 250 || err != nil {
		t.Fatalf("reauth weight %d: %v", w, err)
	}
	badReauth := reauth
	badReauth.sshLock.arrival = 456
	if _, err := sshLockWeight(badReauth); err == nil {
		t.Fatalf("accepted reauth with arrival condition: %#v", badReauth)
	}
	badBlock := block[0]
	badBlock.sshLock.reauth = true
	if _, err := sshLockWeight(badBlock); err == nil {
		t.Fatalf("accepted reauth block: %#v", badBlock)
	}
	for _, change := range []func(*Specification){
		func(s *Specification) { s.Layer = applicationLayers[3] },
		func(s *Specification) { s.sshLock.arrival = 0 },
		func(s *Specification) { s.LUID = 0 },
		func(s *Specification) { s.Application = "" },
		func(s *Specification) { s.InterfaceField = arrivalInterface },
	} {
		invalid := permit
		change(&invalid)
		if _, err := sshLockWeight(invalid); err == nil {
			t.Fatalf("accepted broadened permit: %#v", invalid)
		}
	}
}

func TestIsSSHLockDrop(t *testing.T) {
	const sshd = `C:\Windows\System32\OpenSSH\sshd.exe`
	if !isSSHLockDrop(true, false, "", "", "", "") {
		t.Fatal("direct sshBlockIDs match must be treated as ssh lock drop")
	}
	if !isSSHLockDrop(false, true, sshd, `c:\windows\system32\openssh\sshd.exe`, "TCP", "22") {
		t.Fatal("owned base filter drop for locked sshd TCP 22 must trigger ssh lock prompt path")
	}
	for _, tc := range []struct {
		name                             string
		owned                            bool
		lockPath, eventPath, proto, port string
	}{
		{"not owned base drop", false, sshd, sshd, "TCP", "22"},
		{"lock disabled", true, "", sshd, "TCP", "22"},
		{"wrong app", true, sshd, `C:\Other\app.exe`, "TCP", "22"},
		{"wrong proto", true, sshd, sshd, "UDP", "22"},
		{"wrong port", true, sshd, sshd, "TCP", "445"},
	} {
		if isSSHLockDrop(false, tc.owned, tc.lockPath, tc.eventPath, tc.proto, tc.port) {
			t.Fatalf("%s unexpectedly matched ssh lock drop", tc.name)
		}
	}
}
