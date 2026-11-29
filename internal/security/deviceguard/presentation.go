package deviceguard

import (
	"strconv"
	"strings"
	"suhang/usbnet/internal/security/securitypolicy"
)

func hasKind(d securitypolicy.DeviceRecord, kind securitypolicy.AccessoryKind) bool {
	for _, k := range d.Kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// Product hints affect display only. Full observed classes and admission rules
// remain intact, including auxiliary keyboard functions exposed by a mouse.
func describeDevice(d *securitypolicy.DeviceRecord, tree []securitypolicy.DeviceNode) {
	switch {
	case d.VID == "046D" && modelToken(d.Name, "G610") && hasKind(*d, securitypolicy.KindKeyboard):
		d.DisplayKind = "keyboard"
	case d.VID == "046D" && modelToken(d.Name, "G903") && hasKind(*d, securitypolicy.KindMouse):
		d.DisplayKind = "mouse"
	case d.VID == "0B05" && d.PID == "1939" && hasKind(*d, securitypolicy.KindHID) && !hasKind(*d, securitypolicy.KindKeyboard) && !hasKind(*d, securitypolicy.KindMouse):
		// OpenRGB AsusAuraUSBControllerDetect.cpp identifies this VID/PID as an
		// Aura motherboard controller. It is a product hint, not hardware proof.
		d.Name = "ASUS Aura 燈光控制器"
		d.DisplayKind = "lighting"
		d.Description = "依 VID/PID 識別為 ASUS 主板燈光控制介面（HID）；不代表鍵盤或滑鼠。"
	}
	if d.DisplayKind == "" {
		d.DisplayKind = classifyInputDisplayKind(*d, tree)
	}
	for _, n := range tree {
		if strings.HasPrefix(strings.ToLower(n.Name), "ncm control") {
			if d.DisplayKind == "" {
				d.DisplayKind = "network"
			}
			if genericName(d.Name) || strings.HasPrefix(strings.ToLower(d.Name), "ncm control") {
				d.Name = "NCM USB 網路介面"
			}
			d.Description = "NCM Control 是 USB 網路的控制介面。"
		}
	}
}

func classifyInputDisplayKind(d securitypolicy.DeviceRecord, tree []securitypolicy.DeviceNode) string {
	isKbd := hasKind(d, securitypolicy.KindKeyboard)
	isMouse := hasKind(d, securitypolicy.KindMouse)
	if !isKbd && !isMouse {
		return ""
	}
	if isKbd && !isMouse {
		return "keyboard"
	}
	if isMouse && !isKbd {
		return "mouse"
	}
	kbdMI, mouseMI := 1000, 1000
	hasKbdBoot, hasMouseBoot := false, false
	for _, n := range tree {
		mi := parseInterfaceIndex(n.ID)
		for _, id := range n.CompatibleIDs {
			upper := strings.ToUpper(id)
			switch {
			case strings.HasPrefix(upper, `USB\CLASS_03&SUBCLASS_01&PROT_01`):
				hasKbdBoot = true
				if mi < kbdMI {
					kbdMI = mi
				}
			case strings.HasPrefix(upper, `USB\CLASS_03&SUBCLASS_01&PROT_02`):
				hasMouseBoot = true
				if mi < mouseMI {
					mouseMI = mi
				}
			}
		}
	}
	if hasKbdBoot && !hasMouseBoot {
		return "keyboard"
	}
	if hasMouseBoot && !hasKbdBoot {
		return "mouse"
	}
	if hasKbdBoot && hasMouseBoot {
		if mouseMI < kbdMI {
			return "mouse"
		}
		if kbdMI < mouseMI {
			return "keyboard"
		}
	}
	mouseHits, kbdHits := matchesInputName(d.Name)
	for _, n := range tree {
		if genericName(cleanName(n.Name)) {
			continue
		}
		m, k := matchesInputName(n.Name)
		mouseHits = mouseHits || m
		kbdHits = kbdHits || k
	}
	if mouseHits && !kbdHits {
		return "mouse"
	}
	if kbdHits && !mouseHits {
		return "keyboard"
	}
	return ""
}

func parseInterfaceIndex(id string) int {
	upper := strings.ToUpper(id)
	idx := strings.Index(upper, "&MI_")
	if idx < 0 {
		return 999
	}
	rest := upper[idx+4:]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 999
	}
	v, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 999
	}
	return v
}

func matchesInputName(name string) (mouse, keyboard bool) {
	lower := strings.ToLower(name)
	for _, tok := range []string{"mouse", "滑鼠", "鼠标", "trackball", "trackpad", "touchpad", "superlight", "g903", "g502", "g304", "g305", "viper", "deathadder", "basilisk", "mx master", "mx anywhere"} {
		if containsInputToken(lower, tok) {
			mouse = true
			break
		}
	}
	for _, tok := range []string{"keyboard", "鍵盤", "键盘", "keypad", "g610", "g913", "g915", "huntsman", "blackwidow", "hhkb", "keychron", "realforce", "filco", "leopold", "wooting"} {
		if containsInputToken(lower, tok) {
			keyboard = true
			break
		}
	}
	return mouse, keyboard
}

func containsInputToken(lower, tok string) bool {
	if strings.Contains(tok, " ") || tok[0] > 127 {
		return strings.Contains(lower, tok)
	}
	for _, token := range strings.FieldsFunc(lower, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) {
		if token == tok {
			return true
		}
	}
	return false
}
func modelToken(name, model string) bool {
	for _, token := range strings.FieldsFunc(strings.ToUpper(name), func(r rune) bool { return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') }) {
		if token == model {
			return true
		}
	}
	return false
}

// The caller supplies a fresh exact root observed by the connection manager.
// A generic NCM name or an Apple vendor ID alone never establishes ownership.
func MarkConnectionDevice(devices []securitypolicy.DeviceRecord, root, role string) {
	if root == "" || (role != "Mac" && role != "iPad") {
		return
	}
	for i := range devices {
		for _, id := range devices[i].NodeIDs {
			if strings.EqualFold(id, root) {
				devices[i].Name = role + " · USB Link 連線介面"
				devices[i].DisplayKind = "link"
				devices[i].Description = "USB Link 目前識別的 USB 網路裝置；控制與資料介面已合併顯示。"
				break
			}
		}
	}
}
