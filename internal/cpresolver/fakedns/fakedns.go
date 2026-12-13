// Package fakedns is a tiny DNS server on loopback for tests: it answers A questions from a fixed table and every other question with no
// answer, over TCP (RFC 7766 framing: a two-byte length before each message) and over UDP on the same port. Only tests import it.
package fakedns

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

// Server is a running fake resolver.
type Server struct {
	// Addr is where it listens, 127.0.0.1:port (TCP and UDP).
	Addr string
	// Questions counts the questions it has answered from its table, NXDOMAIN included (A and AAAA alike, over either network; not those refused).
	Questions atomic.Int32
	// TCPQuestions and UDPQuestions count the questions asked over each network, answered or refused.
	TCPQuestions, UDPQuestions atomic.Int32
	refuseUDP                  bool
}

// Start serves answers (a lower-case name without the final dot, to an IPv4 address) over TCP and UDP until the test ends. A name not in
// answers is NXDOMAIN.
func Start(t testing.TB, answers map[string]string) *Server {
	return start(t, answers, false)
}

// StartRefusingUDP is Start whose UDP side answers every question REFUSED, as the control plane resolver does a question that reaches it over
// UDP from outside its own network (Docker Desktop gives it a public source address).
func StartRefusingUDP(t testing.TB, answers map[string]string) *Server {
	return start(t, answers, true)
}

func start(t testing.TB, answers map[string]string, refuseUDP bool) *Server {
	t.Helper()
	pc, ln := listen(t)
	s := &Server{Addr: ln.Addr().String(), refuseUDP: refuseUDP}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			s.UDPQuestions.Add(1)
			var reply []byte
			if s.refuseUDP {
				reply = refused(buf[:n])
			} else {
				reply = s.answer(buf[:n], answers)
			}
			if reply != nil {
				_, _ = pc.WriteTo(reply, from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveTCP(c, answers)
		}
	}()
	return s
}

func (s *Server) serveTCP(c net.Conn, answers map[string]string) {
	defer c.Close()
	for {
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		s.TCPQuestions.Add(1)
		reply := s.answer(q, answers)
		if reply == nil {
			return
		}
		out := binary.BigEndian.AppendUint16(nil, uint16(len(reply)))
		if _, err := c.Write(append(out, reply...)); err != nil {
			return
		}
	}
}

// Silent is an address on loopback where nothing answers DNS (TCP connections are accepted and read but never answered, and UDP is read and
// never answered), closed when the test ends.
func Silent(t testing.TB) string {
	t.Helper()
	pc, ln := listen(t)
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// listen opens a UDP socket and a TCP listener on the same loopback port, both closed when the test ends.
func listen(t testing.TB) (net.PacketConn, net.Listener) {
	t.Helper()
	for range 20 {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp4", pc.LocalAddr().String())
		if err != nil {
			pc.Close() // the port is taken for TCP: try another
			continue
		}
		t.Cleanup(func() { pc.Close(); ln.Close() })
		return pc, ln
	}
	t.Fatal("no loopback port free for both TCP and UDP")
	return nil, nil
}

// refused is the REFUSED answer to the question q, or nil when q is too short to be one.
func refused(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	out := make([]byte, 12)
	copy(out[0:2], q[0:2])
	binary.BigEndian.PutUint16(out[2:4], 0x8105) // a response, recursion desired, REFUSED
	return out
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
