package observe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/state"
)

// Addresses is which addresses signed tasks gave this machine, which of them the agent has let go of by itself after a boot because another
// machine answered, and which it kept because its look found nothing clear (package bootlook).
const Addresses = "addresses"

// AddressesFacts is the `addresses` observation. Every list is sent, empty or not.
type AddressesFacts struct {
	Taken   []AddressOnVLAN        `json:"taken"`
	LetGo   []state.LetGoAddress   `json:"letGo"`
	Unclear []state.UnclearAddress `json:"unclear"`
}

// AddressOnVLAN is one address and the VLAN it is on.
type AddressOnVLAN struct {
	Address string `json:"address"`
	VLANID  int    `json:"vlanId"`
}

// addresses reads the agent's own record: nothing on the machine is asked.
func (c Collector) addresses() (any, string, error) {
	if c.AddressRecord == nil {
		return nil, "", nil
	}
	taken, letGo, unclear := c.AddressRecord()
	facts := AddressesFacts{Taken: []AddressOnVLAN{}, LetGo: append([]state.LetGoAddress{}, letGo...), Unclear: append([]state.UnclearAddress{}, unclear...)}
	for _, t := range taken {
		facts.Taken = append(facts.Taken, AddressOnVLAN{Address: t.Address, VLANID: t.VLANID})
	}
	b, err := json.Marshal(facts)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	return facts, "a" + hex.EncodeToString(sum[:])[:12], nil
}
