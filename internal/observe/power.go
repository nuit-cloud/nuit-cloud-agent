package observe

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Power is what a Raspberry Pi's firmware says about its power and temperature (nuit-cloud-agent#6): too little power, too hot, slowed down.
const Power = "power"

// PowerFacts is the `power` observation.
type PowerFacts struct {
	// Flags is the number `vcgencmd get_throttled` gives, as it is: bits 0 to 3 say what is so now, bits 16 to 19 what was so earlier. 0 is healthy.
	Flags uint32 `json:"flags"`
}

var throttledLine = regexp.MustCompile(`^throttled=0x([0-9a-fA-F]{1,8})$`)

// powerTimeout bounds the question to the firmware, which answers at once or not at all.
const powerTimeout = 5 * time.Second

// power asks the firmware. A machine without vcgencmd, or whose firmware gives no flags, sends nothing: that is not the same as healthy.
func (c Collector) power(ctx context.Context) (any, string, error) {
	if c.Run == nil {
		return nil, "", nil
	}
	ctx, cancel := context.WithTimeout(ctx, powerTimeout)
	defer cancel()
	out, err := c.Run(ctx, "vcgencmd", "get_throttled")
	if err != nil {
		return nil, "", nil
	}
	m := throttledLine.FindStringSubmatch(strings.TrimSpace(out))
	if m == nil {
		return nil, "", nil
	}
	flags, err := strconv.ParseUint(m[1], 16, 32)
	if err != nil {
		return nil, "", nil
	}
	return PowerFacts{Flags: uint32(flags)}, "p" + strconv.FormatUint(flags, 16), nil
}
