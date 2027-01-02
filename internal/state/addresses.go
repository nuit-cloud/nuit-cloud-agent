package state

import (
	"sort"
	"strconv"
	"time"
)

// Addresses is what the agent remembers of the addresses signed tasks gave this machine, and of its look at them after a boot (package
// bootlook). Only an address recorded here is ever let go of by the agent itself: a line in a network file may have another author.
//
// An agent from before this record drops it when it saves the state. The next agent that knows it then starts afresh, which means it keeps
// every address until a task gives it again.
type Addresses struct {
	// Taken are the addresses a signed take put, or made sure of, on this machine and no release has taken off since, nor a look found gone.
	Taken []TakenAddress `json:"taken,omitempty"`
	// LetGo are the addresses the agent let go of by itself and no take has put back since; the newest maxLetGo.
	LetGo []LetGoAddress `json:"letGo,omitempty"`
	// Look is the look of the newest boot this agent knows of.
	Look *BootLook `json:"look,omitempty"`
}

// TakenAddress is one address a signed take gave this machine.
type TakenAddress struct {
	Address string `json:"address"`
	VLANID  int    `json:"vlanId"`
	// BootID is the boot the take was carried out in; empty when it could not be read.
	BootID string `json:"bootId,omitempty"`
}

// LetGoAddress is one address the agent let go of by itself: when, in which boot, and the hardware address that answered for it.
type LetGoAddress struct {
	Address string `json:"address"`
	VLANID  int    `json:"vlanId"`
	MAC     string `json:"mac"`
	At      string `json:"at"`
	BootID  string `json:"bootId"`
}

// UnclearAddress is one address the look could not settle, and why; it was kept.
type UnclearAddress struct {
	Address string `json:"address"`
	VLANID  int    `json:"vlanId"`
	Why     string `json:"why"`
	BootID  string `json:"bootId"`
}

// BootLook is how far the look after one boot has come.
type BootLook struct {
	BootID string `json:"bootId"`
	// UpAt is, for each VLAN, the machine's uptime in seconds when its interface was first seen with a link in this boot.
	UpAt map[int]int64 `json:"upAt,omitempty"`
	// Settled are the addresses that are not looked at again in this boot, as key gives them.
	Settled []string `json:"settled,omitempty"`
	// Unclear are those of them that were kept without an answer to go by.
	Unclear []UnclearAddress `json:"unclear,omitempty"`
}

const (
	maxTaken = 256
	maxLetGo = 16
)

type addressKey struct {
	address string
	vlan    int
}

func without[T any](list []T, k addressKey, of func(T) addressKey) []T {
	var out []T
	for _, x := range list {
		if of(x) != k {
			out = append(out, x)
		}
	}
	return out
}

func takenKey(t TakenAddress) addressKey     { return addressKey{t.Address, t.VLANID} }
func letGoKey(l LetGoAddress) addressKey     { return addressKey{l.Address, l.VLANID} }
func unclearKey(u UnclearAddress) addressKey { return addressKey{u.Address, u.VLANID} }

func newest[T any](list []T, n int) []T {
	if len(list) > n {
		return append([]T(nil), list[len(list)-n:]...)
	}
	return list
}

func (s *State) addressesLocked() *Addresses {
	if s.Addresses == nil {
		s.Addresses = &Addresses{}
	}
	return s.Addresses
}

// forgetLook takes what the look said of an address away: a task has settled it since.
func (a *Addresses) forgetLook(k addressKey) {
	if a.Look != nil {
		a.Look.Unclear = without(a.Look.Unclear, k, unclearKey)
	}
}

// RecordTake remembers that a signed take put this address here in this boot, and saves.
func (s *State) RecordTake(address string, vlanID int, bootID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, k := s.addressesLocked(), addressKey{address, vlanID}
	a.Taken = newest(append(without(a.Taken, k, takenKey), TakenAddress{Address: address, VLANID: vlanID, BootID: bootID}), maxTaken)
	a.LetGo = without(a.LetGo, k, letGoKey)
	a.forgetLook(k)
	return s.saveLocked()
}

// RecordRelease forgets an address that is no longer on this machine (a signed release took it off, or the look after a boot found it
// gone), and saves if it was known.
func (s *State) RecordRelease(address string, vlanID int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, k := s.addressesLocked(), addressKey{address, vlanID}
	before := len(a.Taken)
	a.Taken = without(a.Taken, k, takenKey)
	a.forgetLook(k)
	if len(a.Taken) == before {
		return nil
	}
	return s.saveLocked()
}

// BeginBoot says whether there is a look to do, or to finish, in the boot with this id. The first time this agent sees any boot there is
// none: it was installed or updated while the machine ran, which is not a boot. An error means it could not be saved; then nothing is looked at.
func (s *State) BeginBoot(bootID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.addressesLocked()
	before := a.Look
	if before != nil && before.BootID == bootID {
		return len(a.toLookAt()) > 0, nil
	}
	a.Look = &BootLook{BootID: bootID}
	if before == nil {
		for _, t := range a.Taken {
			a.Look.settle(takenKey(t))
		}
	}
	if err := s.saveLocked(); err != nil {
		a.Look = before
		return false, err
	}
	return len(a.toLookAt()) > 0, nil
}

func (k addressKey) String() string { return strconv.Itoa(k.vlan) + "/" + k.address }

func (l *BootLook) settle(k addressKey) {
	if !l.settled(k) {
		l.Settled = append(l.Settled, k.String())
	}
}

func (l *BootLook) settled(k addressKey) bool {
	for _, x := range l.Settled {
		if x == k.String() {
			return true
		}
	}
	return false
}

func (a *Addresses) toLookAt() []TakenAddress {
	var out []TakenAddress
	if a.Look == nil {
		return nil
	}
	for _, t := range a.Taken {
		if t.BootID != a.Look.BootID && !a.Look.settled(takenKey(t)) {
			out = append(out, t)
		}
	}
	return out
}

// ToLookAt are the addresses this boot's look has not settled. One a task gave since the boot is not among them: the platform has said
// since then that it belongs here.
func (s *State) ToLookAt() []TakenAddress {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addressesLocked().toLookAt()
}

// LinkUp remembers the uptime at which a VLAN's interface was first seen with a link in this boot, and returns it.
func (s *State) LinkUp(vlanID int, uptime int64) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.addressesLocked().Look
	if l == nil {
		return uptime, nil
	}
	if at, ok := l.UpAt[vlanID]; ok {
		return at, nil
	}
	if l.UpAt == nil {
		l.UpAt = map[int]int64{}
	}
	l.UpAt[vlanID] = uptime
	return uptime, s.saveLocked()
}

// Settle ends the look at an address that stays; why is set when nothing clear was found out.
func (s *State) Settle(address string, vlanID int, why string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, k := s.addressesLocked(), addressKey{address, vlanID}
	if a.Look == nil {
		return nil
	}
	a.Look.settle(k)
	a.forgetLook(k)
	if why != "" {
		a.Look.Unclear = append(a.Look.Unclear, UnclearAddress{Address: address, VLANID: vlanID, Why: why, BootID: a.Look.BootID})
	}
	return s.saveLocked()
}

// RecordLetGo remembers that the agent let go of an address by itself: it is no longer one a take put here.
func (s *State) RecordLetGo(address string, vlanID int, mac string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, k := s.addressesLocked(), addressKey{address, vlanID}
	boot := ""
	if a.Look != nil {
		boot = a.Look.BootID
		a.Look.settle(k)
	}
	a.forgetLook(k)
	a.Taken = without(a.Taken, k, takenKey)
	a.LetGo = newest(append(without(a.LetGo, k, letGoKey), LetGoAddress{Address: address, VLANID: vlanID, MAC: mac, At: at.UTC().Format(time.RFC3339), BootID: boot}), maxLetGo)
	return s.saveLocked()
}

// AddressRecord is a copy of what is remembered, in a fixed order.
func (s *State) AddressRecord() (taken []TakenAddress, letGo []LetGoAddress, unclear []UnclearAddress) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.addressesLocked()
	taken = append(taken, a.Taken...)
	letGo = append(letGo, a.LetGo...)
	if a.Look != nil {
		unclear = append(unclear, a.Look.Unclear...)
	}
	sort.Slice(taken, func(i, j int) bool { return takenKey(taken[i]).less(takenKey(taken[j])) })
	sort.Slice(letGo, func(i, j int) bool { return letGoKey(letGo[i]).less(letGoKey(letGo[j])) })
	sort.Slice(unclear, func(i, j int) bool { return unclearKey(unclear[i]).less(unclearKey(unclear[j])) })
	return taken, letGo, unclear
}

func (k addressKey) less(o addressKey) bool {
	if k.vlan != o.vlan {
		return k.vlan < o.vlan
	}
	return k.address < o.address
}
