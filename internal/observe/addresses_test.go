package observe

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/state"
)

func TestTheAddressesObservation(t *testing.T) {
	s := state.New(t.TempDir())
	c := Collector{AddressRecord: s.AddressRecord}
	read := func() (string, string) {
		data, version, err := c.Collect(context.Background(), Addresses)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(data)
		return string(b), version
	}
	empty, v0 := read()
	if empty != `{"taken":[],"letGo":[],"unclear":[]}` || v0 == "" {
		t.Fatal(empty, v0)
	}
	if err := s.RecordTake("192.168.50.30", 7, "boot-1"); err != nil {
		t.Fatal(err)
	}
	got, v1 := read()
	if got != `{"taken":[{"address":"192.168.50.30","vlanId":7}],"letGo":[],"unclear":[]}` || v1 == v0 {
		t.Fatal(got, v1)
	}
	if _, again := read(); again != v1 {
		t.Fatal("an unchanged record has another version")
	}
	if !c.Known(Addresses) {
		t.Fatal("not known")
	}
	if data, _, _ := (Collector{}).Collect(context.Background(), Addresses); data != nil {
		t.Fatal("sent without a record")
	}
}
