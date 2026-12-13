// Package fakedns is a tiny DNS server on loopback for tests: it answers A questions from a fixed table and every other question with no
// answer. Only tests import it.
package fakedns

import (
	"encoding/binary"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

// Server is a running fake resolver.
type Server struct {
	// Addr is where it listens, 127.0.0.1:port (UDP).
	Addr string
	// Questions counts the questions it has been asked (A and AAAA alike).
	Questions atomic.Int32
}

// Start serves answers (a lower-case name without the final dot, to an IPv4 address) until the test ends. A name not in answers is NXDOMAIN.
func Start(t testing.TB, answers map[string]string) *Server {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: pc.LocalAddr().String()}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if reply := s.answer(buf[:n], answers); reply != nil {
				_, _ = pc.WriteTo(reply, from)
			}
		}
	}()
	return s
}

// Silent is an address on loopback where nothing answers DNS (a UDP socket that reads and never replies), closed when the test ends.
func Silent(t testing.TB) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().String()
}

func (s *Server) answer(q []byte, answers map[string]string) []byte {
	if len(q) < 12 || binary.BigEndian.Uint16(q[4:6]) != 1 {
		return nil
	}
	s.Questions.Add(1)
	// the question: labels up to the zero byte, then type and class
	i := 12
	var labels []string
	for i < len(q) && q[i] != 0 {
		l := int(q[i])
		if l&0xc0 != 0 || i+1+l > len(q) {
			return nil
		}
		labels = append(labels, string(q[i+1:i+1+l]))
		i += 1 + l
	}
	if i+5 > len(q) {
		return nil
	}
	qEnd := i + 5
	qtype := binary.BigEndian.Uint16(q[i+1 : i+3])
	name := strings.ToLower(strings.Join(labels, "."))
	ip, known := answers[name]
	var a net.IP
	if known {
		a = net.ParseIP(ip).To4()
	}
	out := make([]byte, 12, 64)
	copy(out[0:2], q[0:2])
	flags := uint16(0x8180) // a response, recursion desired and available
	if !known {
		flags |= 3 // NXDOMAIN
	}
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1)
	out = append(out, q[12:qEnd]...)
	if known && qtype == 1 && a != nil {
		binary.BigEndian.PutUint16(out[6:8], 1)
		out = append(out, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		out = append(out, a...)
	}
	return out
}
