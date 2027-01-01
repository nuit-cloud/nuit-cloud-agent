package survey

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func modes(bits ...int) []uint32 {
	out := make([]uint32, 4)
	for _, b := range bits {
		out[b/32] |= 1 << (b % 32)
	}
	return out
}

func TestMaxSpeedIsTheHighestSupportedModeAndNeverAGuess(t *testing.T) {
	for name, c := range map[string]struct {
		supported []uint32
		want      int
	}{
		"100 Mb/s port":                  {modes(0, 1, 2, 3, 6, 7, 9), 100},
		"gigabit port":                   {modes(0, 1, 2, 3, 4, 5, 6, 7, 9, 13, 14), 1000},
		"2.5 gigabit copper":             {modes(3, 5, 6, 7, 47), 2500},
		"10 gigabit copper":              {modes(5, 12, 47, 48), 10000},
		"400 gigabit, third word":        {modes(69), 400000},
		"1.6 terabit, the last mode":     {modes(124), 1600000},
		"nothing with a speed":           {modes(6, 7, 13, 20, 49), 0},
		"a mode newer than this agent":   {modes(3, 125), 0},
		"the driver does not say":        {nil, 0},
		"a longer bitmap, nothing in it": {append(modes(3), 0, 0), 100},
	} {
		if got := maxSpeed(c.supported); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

func TestTheSurveySaysWhatAWiredPortSupports(t *testing.T) {
	root := t.TempDir()
	port := func(name, speed string) {
		dir := filepath.Join(root, "sys", "class", "net", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "speed"), []byte(speed), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	port("slow0", "100")
	port("held0", "100")
	port("mute0", "100")
	port("odd0", "1000")
	port("down0", "-1")
	port("wlan0", "-1")
	if err := os.MkdirAll(filepath.Join(root, "sys", "class", "net", "wlan0", "wireless"), 0o755); err != nil {
		t.Fatal(err)
	}
	gigabit := modes(3, 5, 6, 7)
	supported := map[string][]uint32{"slow0": modes(2, 3, 6), "held0": gigabit, "odd0": modes(3), "down0": gigabit, "wlan0": gigabit}
	var names []net.Interface
	for _, n := range []string{"slow0", "held0", "mute0", "odd0", "down0", "wlan0"} {
		names = append(names, net.Interface{Name: n})
	}
	n := collectNetwork(Sources{Root: root, Interfaces: func() ([]net.Interface, error) { return names, nil }, Addrs: func(net.Interface) ([]net.Addr, error) { return nil, nil },
		LinkModes: func(name string) []uint32 { return supported[name] }}, func(string, error) {})
	for _, i := range n.Interfaces {
		want := map[string]int{"slow0": 100, "held0": 1000, "down0": 1000}[i.Name]
		if i.MaxSpeedMbps != want {
			t.Errorf("%s: %d, want %d", i.Name, i.MaxSpeedMbps, want)
		}
		text, _ := json.Marshal(i)
		if strings.Contains(string(text), "maxSpeedMbps") != (want > 0) {
			t.Errorf("%s: %s", i.Name, text)
		}
	}
}
