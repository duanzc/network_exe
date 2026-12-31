package scan

import (
	_ "embed"
	"strings"
	"sync"
)

//go:embed oui.txt
var ouiData string

var (
	ouiOnce sync.Once
	ouiMap  map[string]string
)

func loadOUI() {
	ouiMap = make(map[string]string, 42000)
	for _, line := range strings.Split(ouiData, "\n") {
		if len(line) > 7 && line[6] == '|' {
			ouiMap[line[:6]] = strings.TrimSpace(line[7:])
		}
	}
}

// VendorByMAC returns the IEEE OUI vendor name for a MAC address string.
func VendorByMAC(mac string) string {
	ouiOnce.Do(loadOUI)
	clean := strings.ToUpper(strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(mac))
	if len(clean) < 6 {
		return ""
	}
	return ouiMap[clean[:6]]
}
