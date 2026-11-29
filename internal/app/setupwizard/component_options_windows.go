//go:build windows && amd64

package setupwizard

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

const componentOptionsKey = `Software\USB Link\Setup Components`

// Remember only checkboxes for this Windows account and package version.
// Every invocation starts on the welcome page with consent unset.
func LoadComponentOptions(version string) Options {
	k, err := registry.OpenKey(registry.CURRENT_USER, componentOptionsKey, registry.QUERY_VALUE)
	if err != nil {
		return Options{}
	}
	defer k.Close()
	mask, kind, err := k.GetIntegerValue(version)
	if err != nil || kind != registry.DWORD {
		return Options{}
	}
	return optionsFromSelectionMask(mask)
}

func SaveComponentOptions(version string, options Options) error {
	mask := options.selectionMask()
	if mask == 0 {
		k, err := registry.OpenKey(registry.CURRENT_USER, componentOptionsKey, registry.SET_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer k.Close()
		err = k.DeleteValue(version)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, componentOptionsKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(version, mask)
}
