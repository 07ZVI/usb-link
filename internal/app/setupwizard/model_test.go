package setupwizard

import (
	"reflect"
	"testing"
)

func TestLicenseBlocksEveryRouteToInstallation(t *testing.T) {
	m := Model{}
	if !m.Next() || m.Page != License || m.Next() {
		t.Fatal("license was bypassed")
	}
	m.Accepted = true
	for m.Page < Ready {
		if !m.Next() {
			t.Fatal("cannot proceed")
		}
	}
	if !m.Back() || !m.Back() || m.Page != License {
		t.Fatal("cannot revisit license")
	}
	m.Accepted = false
	if m.Next() {
		t.Fatal("revoked agreement was accepted")
	}
	m.Page = Ready
	if m.Next() {
		t.Fatal("ready page bypassed revoked agreement")
	}
	m.Accepted = true
	if !m.Next() || m.Page != Installing || m.Back() || m.Next() {
		t.Fatal("installation must own navigation")
	}
}

func TestOnlySelectedOptionalComponentsArePrepared(t *testing.T) {
	cases := []struct {
		o    Options
		want []string
	}{
		{Options{}, []string{"wintun", "dotnet"}},
		{Options{IPad: true}, []string{"wintun", "dotnet", "apple-support", "apple-driver"}},
		{Options{MacTools: true}, []string{"wintun", "dotnet", "zadig"}},
		{Options{IPad: true, MacTools: true}, []string{"wintun", "dotnet", "apple-support", "apple-driver", "zadig"}},
	}
	for _, c := range cases {
		if !reflect.DeepEqual(c.o.Dependencies(), c.want) {
			t.Fatalf("%+v selected wrong packages", c.o)
		}
	}
}
func TestRememberedComponentChoicesDoNotCarryConsent(t *testing.T) {
	for _, saved := range []Options{{}, {IPad: true}, {MacTools: true}, {IPad: true, MacTools: true}} {
		m := Model{Options: optionsFromSelectionMask(uint64(saved.selectionMask()))}
		if m.Options != saved {
			t.Fatalf("component options changed: saved=%+v loaded=%+v", saved, m.Options)
		}
		if m.Accepted || !m.Next() || m.Page != License || m.Next() {
			t.Fatal("restored component choices bypassed the license page")
		}
	}
	if got := optionsFromSelectionMask(4); got != (Options{}) {
		t.Fatalf("unknown selection bits were accepted: %+v", got)
	}
}
