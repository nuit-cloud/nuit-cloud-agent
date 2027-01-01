package observe

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestPowerSendsTheFirmwaresFlagsAsTheyAre(t *testing.T) {
	for out, want := range map[string]string{"throttled=0x50005\n": `{"flags":327685}`, "throttled=0x0\n": `{"flags":0}`, "throttled=0xE0008": `{"flags":917512}`} {
		var asked []string
		c := Collector{Run: func(ctx context.Context, name string, args ...string) (string, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("asked without a time limit")
			}
			asked = append([]string{name}, args...)
			return out, nil
		}}
		if !c.Known(Power) {
			t.Fatal("power is not a known kind")
		}
		data, version, err := c.Collect(context.Background(), Power)
		got, _ := json.Marshal(data)
		if err != nil || string(got) != want || version == "" {
			t.Errorf("%q: %s %q %v", out, got, version, err)
		}
		if len(asked) != 2 || asked[0] != "vcgencmd" || asked[1] != "get_throttled" {
			t.Errorf("ran %v", asked)
		}
	}
}

func TestPowerHasAnotherVersionOnlyForOtherFlags(t *testing.T) {
	version := func(out string) string {
		_, v, _ := Collector{Run: func(context.Context, string, ...string) (string, error) { return out, nil }}.Collect(context.Background(), Power)
		return v
	}
	if version("throttled=0x50005") != version("throttled=0x50005\n") || version("throttled=0x50005") == version("throttled=0x50000") {
		t.Error("the version does not follow the flags")
	}
}

func TestPowerSendsNothingWhenTheMachineDoesNotSay(t *testing.T) {
	for name, run := range map[string]func(context.Context, string, ...string) (string, error){
		"no vcgencmd": func(context.Context, string, ...string) (string, error) { return "", errors.New("not found") },
		"failed": func(context.Context, string, ...string) (string, error) {
			return "throttled=0x0", errors.New("exit status 255")
		},
		"no device": func(context.Context, string, ...string) (string, error) {
			return "Can't open device file: /dev/vcio_gencmd", nil
		},
		"another answer": func(context.Context, string, ...string) (string, error) {
			return "error=1 error_msg=\"Command not registered\"", nil
		},
		"too long":        func(context.Context, string, ...string) (string, error) { return "throttled=0x123456789", nil },
		"more after it":   func(context.Context, string, ...string) (string, error) { return "throttled=0x5 and more", nil },
		"nothing printed": func(context.Context, string, ...string) (string, error) { return "", nil },
		"no runner":       nil,
	} {
		if data, version, err := (Collector{Run: run}).Collect(context.Background(), Power); data != nil || version != "" || err != nil {
			t.Errorf("%s: %v %q %v", name, data, version, err)
		}
	}
}
