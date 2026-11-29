package usbgateway

import (
	"fmt"
	"strings"
)

type sshLockScope struct {
	active  bool
	reauth  bool
	arrival uint64
}

func sshBlockPolicy(path string) [2]Specification {
	return [2]Specification{
		{Layer: applicationLayers[1], Application: path, sshLock: sshLockScope{active: true}},
		{Layer: applicationLayers[3], Application: path, sshLock: sshLockScope{active: true}},
	}
}

func sshPermitPolicy(path string, delivery, arrival uint64) Specification {
	return Specification{Layer: applicationLayers[1], InterfaceField: localInterface, LUID: delivery, Application: path,
		Permit: true, sshLock: sshLockScope{active: true, arrival: arrival}}
}

func sshReauthPermitPolicy(path string, delivery uint64) Specification {
	return Specification{Layer: applicationLayers[1], InterfaceField: localInterface, LUID: delivery, Application: path,
		Permit: true, sshLock: sshLockScope{active: true, reauth: true}}
}

func sshLockWeight(spec Specification) (uint64, error) {
	if spec.sshLock.active && spec.Application != "" {
		if spec.Permit && spec.Layer == applicationLayers[1] && spec.InterfaceField == localInterface && spec.LUID != 0 {
			if spec.sshLock.reauth && spec.sshLock.arrival == 0 {
				return 250, nil
			}
			if !spec.sshLock.reauth && spec.sshLock.arrival != 0 {
				return 300, nil
			}
		}
		if !spec.Permit && !spec.sshLock.reauth && (spec.Layer == applicationLayers[1] || spec.Layer == applicationLayers[3]) &&
			spec.InterfaceField == "" && spec.LUID == 0 && spec.sshLock.arrival == 0 {
			return 200, nil
		}
	}
	return 0, fmt.Errorf("SSH_LOCK_FILTER_INVALID")
}

func isSSHLockDrop(sshBlockMatched, ownedBaseDrop bool, sshLockPath, eventPath, protocol, localPort string) bool {
	if sshBlockMatched {
		return true
	}
	if !ownedBaseDrop || sshLockPath == "" || protocol != "TCP" || localPort != "22" {
		return false
	}
	return strings.EqualFold(eventPath, sshLockPath)
}
