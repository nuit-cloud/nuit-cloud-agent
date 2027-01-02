// Package client is the agent's side of the platform's HTTP API. The agent only ever calls out; nothing here listens.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/cmdrec"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/cpresolver"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/taskverify"
)

// Client talks to one platform.
//
// It reaches it by the platform's name, and, if that does not work, by fixed addresses the platform has told it about (see
// SetFallbacks). A fallback is only a different place to connect to: the request is still for the platform's name, so the
// certificate is checked against that name and an address that is not really the platform cannot be talked to. This is what keeps
// an agent in touch when the platform's name cannot be resolved, or what the name points at is down.
//
// When the platform has named the control plane resolver (see SetResolvers), the platform's name is looked up there and never through the
// machine's own resolvers (nuit-cloud/nuit-cloud#260): the agent is a control plane service, so it depends only on the control plane it is
// reaching. If no control plane resolver answers, the name route fails like any unreachable route and the fallback addresses are tried.
type Client struct {
	BaseURL    string
	HTTP       *http.Client
	Version    string
	Credential string

	// Observer, if set, reads the small facts the platform asks for with the check-in (see internal/observe). Nothing is read or sent unless the
	// platform's last answer listed the kind, this agent knows it, and it is due.
	Observer Observer
	// TrustVersion, if set, is the highest machine-task trust file version accepted (machinetaskrun.Agent.TrustVersion), sent with each
	// check-in; unset sends 0.
	TrustVersion func() int64
	// Now is the clock, replaceable in tests.
	Now func() time.Time
	// offset is the platform's time minus this machine's, as last measured from a check-in answer; offsetKnown says there has been one.
	offset      time.Duration
	offsetKnown bool

	// host and port are the platform's, from BaseURL: what the name route connects to.
	host, port string

	mu        sync.Mutex
	fallbacks []string
	// resolvers are the control plane resolver's addresses (`a.b.c.d:port`); none: the name is looked up as any other.
	resolvers []string
	// wanted is what the platform last asked to be sent with the check-in; sent is what the agent last sent of each kind, and when it last read it.
	wanted []Want
	sent   map[string]sentRecord
	// again counts, for each kind, the requests to read and send it that no check-in has met yet (SendAgain).
	again map[string]int
	// preferred is the route that worked last: 0 is the name, n is fallbacks[n-1].
	preferred int
}

type routeKey struct{}

// MaxFallbacks is how many fixed addresses an agent keeps.
const MaxFallbacks = 4

// MaxResolvers is how many control plane resolver addresses an agent keeps.
const MaxResolvers = cpresolver.Max

// validFallback is ValidFallback and validResolver ValidResolver; a test replaces them to use loopback servers.
var (
	validFallback = ValidFallback
	validResolver = ValidResolver
)

// ValidFallback reports whether s is `host:port` with a private IPv4 host. A platform that tells an agent to connect to a public
// address is refused: fallbacks exist for the platform's own network.
func ValidFallback(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil || !ip.IsPrivate() {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

// ValidResolver reports whether s is a control plane resolver address the agent will ask: `a.b.c.d:port`, a private IPv4 address. A
// public resolver is refused, as a public fallback is: the control plane resolver is on the platform's own network.
func ValidResolver(s string) bool { return cpresolver.ValidAddress(s) }

// SetFallbacks replaces the fixed addresses to try when the name does not work, keeping only valid ones (at most MaxFallbacks),
// and returns what it kept.
func (c *Client) SetFallbacks(list []string) []string {
	kept := cpresolver.Keep(list, validFallback)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fallbacks = kept
	if c.preferred > len(kept) {
		c.preferred = 0
	}
	return kept
}

// SetResolvers replaces the control plane resolver's addresses the platform's name is looked up through, keeping only valid ones (at most
// MaxResolvers), and returns what it kept. None (an empty list) means the name is looked up as before, by the machine's own resolvers.
func (c *Client) SetResolvers(list []string) []string {
	kept := cpresolver.Keep(list, validResolver)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resolvers = kept
	return kept
}

func (c *Client) knownResolvers() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.resolvers...)
}

// Route says how the platform was last reached: its name (through the control plane resolver when there is one), or a fixed address.
func (c *Client) Route() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.preferred == 0 || c.preferred > len(c.fallbacks) {
		if len(c.resolvers) > 0 {
			return "by name through the control plane resolver"
		}
		return "by name"
	}
	return "by address " + c.fallbacks[c.preferred-1]
}

// order lists the routes to try: the one that worked last, then the name, then the rest.
func (c *Client) order() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	routes := []int{c.preferred}
	for r := 0; r <= len(c.fallbacks); r++ {
		if r != c.preferred {
			routes = append(routes, r)
		}
	}
	return routes
}

// dial is the transport's way of connecting: to the address the request names, unless the request was given a fallback route. On the
// name route, the platform's name is looked up through the control plane resolver when there is one (never the machine's resolvers), and
// each address it gives is tried in turn.
func (c *Client) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if r, ok := ctx.Value(routeKey{}).(int); ok && r > 0 {
		c.mu.Lock()
		var target string
		if r <= len(c.fallbacks) {
			target = c.fallbacks[r-1]
		}
		c.mu.Unlock()
		if target != "" {
			return d.DialContext(ctx, network, target)
		}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !strings.EqualFold(host, c.host) || net.ParseIP(host) != nil {
		return d.DialContext(ctx, network, addr) // not the platform's name (a proxy, an address): as it is
	}
	resolvers := c.knownResolvers()
	if len(resolvers) == 0 {
		return d.DialContext(ctx, network, addr)
	}
	ips, err := cpresolver.Lookup(ctx, resolvers, host)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: fmt.Errorf("the platform's name could not be looked up: %w", err)}
	}
	var lastErr error
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// New makes a client. It refuses a plain-http address unless allowInsecureHTTP is set: the enrollment code and the agent's
// credential must not cross a network in the clear.
func New(baseURL, version string, allowInsecureHTTP bool) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%q is not a platform address", baseURL)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && allowInsecureHTTP) {
		return nil, errors.New("the platform address must be https:// (pass --insecure-http only for a trusted test network)")
	}
	c := &Client{BaseURL: u.String(), Version: version, host: u.Hostname(), port: u.Port()}
	if c.port == "" {
		c.port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	// Each request makes its own connection, so which route it used is never a pooled connection's doing.
	c.HTTP = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DialContext: c.dial, DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second, Proxy: http.ProxyFromEnvironment}}
	return c, nil
}

// StatusError is a refusal or failure the platform answered with.
type StatusError struct {
	Status  int
	Message string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("the platform answered %d: %s", e.Status, e.Message)
}

// Unauthorized reports a 401: the code, or the agent's credential, is not (or is no longer) accepted.
func (e *StatusError) Unauthorized() bool { return e.Status == http.StatusUnauthorized }

// EnrollResponse is the platform's answer to a first call.
type EnrollResponse struct {
	MachineID           string `json:"machineId"`
	Name                string `json:"name"`
	Credential          string `json:"credential"`
	PollIntervalSeconds int    `json:"pollIntervalSeconds"`
	TaskSigning         struct {
		Keys []taskverify.Key `json:"keys"`
	} `json:"taskSigning"`
	// FallbackAddresses are fixed places to connect to when the platform's name does not work (omitted: none configured).
	FallbackAddresses []string `json:"fallbackAddresses,omitempty"`
	// ControlPlaneResolvers are the control plane resolver's addresses (`a.b.c.d:port`) to look the platform's name up through (omitted or
	// empty: none configured, or an older platform).
	ControlPlaneResolvers []string `json:"controlPlaneResolvers,omitempty"`
}

// CheckInResponse is the answer to a routine call: when to call again, and the signed tasks waiting.
type CheckInResponse struct {
	MachineID           string                `json:"machineId"`
	Name                string                `json:"name"`
	PollIntervalSeconds int                   `json:"pollIntervalSeconds"`
	Tasks               []taskverify.Envelope `json:"tasks"`
	// FallbackAddresses: see EnrollResponse. Absent means unchanged; an empty list clears them.
	FallbackAddresses *[]string `json:"fallbackAddresses,omitempty"`
	// ControlPlaneResolvers: see EnrollResponse. Absent (an older platform) means unchanged; an empty list clears them, and the name is looked
	// up by the machine's own resolvers again.
	ControlPlaneResolvers *[]string `json:"controlPlaneResolvers,omitempty"`
	// Observe is what the platform wants sent with the check-in and how often. Absent means unchanged; an empty list asks for none.
	Observe *[]Want `json:"observe,omitempty"`
	// ServerTime is the platform's time as it answered (RFC 3339): what a task's expiry is judged against, so a machine whose own clock is wrong still runs
	// the tasks it is sent.
	ServerTime string `json:"serverTime,omitempty"`
	// Trust is the newest machine-task trust file, in its envelope (ADR 0007): the signers this machine trusts, their scopes, and the definitions
	// the platform owner allowed. Absent means unchanged; the agent keeps the newest valid one it has been sent.
	Trust json.RawMessage `json:"trust,omitempty"`
	// MachineTaskRuns are signed runs of task definitions waiting for this machine.
	MachineTaskRuns []MachineTaskRun `json:"machineTaskRuns,omitempty"`
}

// MachineTaskRun is one run of a task definition, as the platform delivers it: the capability's signed run, and the definition's signature
// (`<digest>.sig`, made by the capability's release key). Both are kept as received and checked by internal/machinetaskrun; nothing in them is
// trusted before that.
type MachineTaskRun struct {
	RunEnvelope         json.RawMessage `json:"runEnvelope"`
	DefinitionSignature json.RawMessage `json:"definitionSignature"`
}

// RunReport is what the agent says about a run of a task definition: refused (with the shared refusal code), failed before anything ran
// (Error), or run (Exit, Output, Record).
type RunReport struct {
	// RunID names the run as the platform delivered it: sha256 of its envelope's payload, exactly the text received. Set whenever the envelope
	// has a payload string, so even a run whose signature does not verify can be matched to its delivery.
	RunID string `json:"runId,omitempty"`
	// Nonce and Definition are set only once the run's signature has verified (and it is for this machine).
	Nonce      string         `json:"nonce,omitempty"`
	Definition *RunDefinition `json:"definition,omitempty"`
	// OK is true only when the program ran and exited 0 within its time limit.
	OK      bool        `json:"ok"`
	Refused *RunRefusal `json:"refused,omitempty"`
	// Error says why an accepted run did not run (its definition could not be fetched, its nonce could not be recorded). Its nonce was not
	// used, so the same run may be delivered again until it expires.
	Error           string         `json:"error,omitempty"`
	Exit            *int           `json:"exit,omitempty"`
	Output          string         `json:"output,omitempty"`
	OutputTruncated bool           `json:"outputTruncated,omitempty"`
	Record          *cmdrec.Record `json:"record,omitempty"`
}

// RunDefinition names a run's definition.
type RunDefinition struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

// RunRefusal is why the agent refused a run: a code from the shared list (machinetasks.Refusals) or one of the agent's own, and a reason for people.
type RunRefusal struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

// Report is what the agent says about a task.
type Report struct {
	Status   string `json:"status"` // running, done or failed
	ExitCode *int   `json:"exitCode,omitempty"`
	Output   string `json:"output,omitempty"`
	Result   any    `json:"result,omitempty"`
}

// Enroll trades an enrollment code for an identity of its own.
func (c *Client) Enroll(ctx context.Context, code, hostname string) (*EnrollResponse, error) {
	var out EnrollResponse
	err := c.do(ctx, "/api/agent/enroll", map[string]string{"code": code, "hostname": hostname, "agentVersion": c.Version}, false, &out)
	return &out, err
}

// ClockOffset is the platform's time minus this machine's, as measured at the last check-in, and whether there has been one. The agent judges a task's
// expiry by this machine's time plus it: the clock of a freshly installed machine can be hours out, and then every task would look expired, including
// the one that would put the clock right. The time comes over the same authenticated connection the tasks do.
func (c *Client) ClockOffset() (time.Duration, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.offset, c.offsetKnown
}

// Observer reads one kind of observation.
type Observer interface {
	Known(kind string) bool
	// Collect reads a kind: the data to send and its version (a digest of the fact, equal when the fact has not changed).
	Collect(ctx context.Context, kind string) (data any, version string, err error)
}

// Want is a kind of observation the platform asks for, and how often.
type Want struct {
	Kind            string `json:"kind"`
	IntervalSeconds int    `json:"intervalSeconds"`
	// Have is the version the platform already holds for this machine. A kind is sent only when this agent's version differs from it.
	Have string `json:"have,omitempty"`
}

// Observation is one fact sent with a check-in.
type Observation struct {
	Kind       string `json:"kind"`
	ObservedAt string `json:"observedAt"`
	Version    string `json:"version"`
	Data       any    `json:"data"`
}

// sentRecord is what the agent last sent of a kind, and when it last read it.
type sentRecord struct {
	version string
	sentAt  time.Time
	readAt  time.Time
}

type checkInBody struct {
	Observations []Observation `json:"observations,omitempty"`
	// MachineTaskTrustVersion is the highest machine-task trust file version this agent has accepted (0: none), so the platform sends `trust`
	// only when it has a newer one.
	MachineTaskTrustVersion int64 `json:"machineTaskTrustVersion"`
}

const (
	minObserveInterval = time.Minute
	maxObserveInterval = 24 * time.Hour
	maxWanted          = 16
)

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// due reads what the platform asked for and sends only what has changed. A kind is read at most once per interval, and sent only when this
// agent's version of it differs from the one the platform says it holds (`Have`), so an unchanged fact costs no traffic at all. The agent remembers
// when it last read and sent each kind, so a kind the platform keeps not holding (it refused it, or lost it) is tried again once per interval,
// not at every check-in. A read that fails is skipped and tried at the next one.
func (c *Client) due(ctx context.Context) ([]Observation, []sentUpdate) {
	if c.Observer == nil {
		return nil, nil
	}
	c.mu.Lock()
	wanted := append([]Want(nil), c.wanted...)
	c.mu.Unlock()
	var list []Observation
	var updates []sentUpdate
	now := c.now()
	for _, w := range wanted {
		if !c.Observer.Known(w.Kind) {
			continue
		}
		c.mu.Lock()
		rec, had := c.sent[w.Kind]
		again := c.again[w.Kind]
		c.mu.Unlock()
		interval := time.Duration(w.IntervalSeconds) * time.Second
		if again == 0 && had && now.Sub(rec.readAt) < interval {
			continue
		}
		data, version, err := c.Observer.Collect(ctx, w.Kind)
		if err != nil || data == nil || version == "" {
			continue
		}
		rec.readAt = now
		if again == 0 && version == w.Have {
			// the platform already holds exactly this: nothing to send
			updates = append(updates, sentUpdate{kind: w.Kind, rec: sentRecord{version: version, sentAt: rec.sentAt, readAt: now}})
			continue
		}
		list = append(list, Observation{Kind: w.Kind, ObservedAt: now.UTC().Format(time.RFC3339), Version: version, Data: data})
		updates = append(updates, sentUpdate{kind: w.Kind, again: again, rec: sentRecord{version: version, sentAt: now, readAt: now}})
	}
	return list, updates
}

type sentUpdate struct {
	kind string
	rec  sentRecord
	// again is how many requests to send it again this reading meets: one made since it was read is not among them.
	again int
}

// SendAgain has a kind read at the next check-in and sent whatever version the platform holds: something changed that an unchanged version
// would hide, or that should not wait for the interval. It counts only while the platform asks for the kind.
func (c *Client) SendAgain(kind string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.again == nil {
		c.again = map[string]int{}
	}
	c.again[kind]++
}

// CheckIn is the routine call. It carries the observations the platform asked for that are due.
func (c *Client) CheckIn(ctx context.Context) (*CheckInResponse, error) {
	list, updates := c.due(ctx)
	var out CheckInResponse
	sent := c.now()
	var trustVersion int64
	if c.TrustVersion != nil {
		trustVersion = c.TrustVersion()
	}
	err := c.do(ctx, "/api/agent/checkin", checkInBody{Observations: list, MachineTaskTrustVersion: trustVersion}, true, &out)
	if err == nil {
		c.mu.Lock()
		// The platform's time, taken to be that of the middle of the exchange.
		if t, perr := time.Parse(time.RFC3339Nano, out.ServerTime); perr == nil {
			received := c.now()
			if received.Before(sent) {
				received = sent
			}
			c.offset = t.Sub(sent.Add(received.Sub(sent) / 2))
			c.offsetKnown = true
		}
		if c.sent == nil {
			c.sent = map[string]sentRecord{}
		}
		for _, u := range updates {
			c.sent[u.kind] = u.rec
			if u.again > 0 {
				c.again[u.kind] -= u.again
			}
		}
		if out.Observe != nil {
			c.wanted = c.wanted[:0]
			for _, w := range *out.Observe {
				if len(c.wanted) >= maxWanted {
					break
				}
				d := time.Duration(w.IntervalSeconds) * time.Second
				if d < minObserveInterval {
					d = minObserveInterval
				}
				if d > maxObserveInterval {
					d = maxObserveInterval
				}
				c.wanted = append(c.wanted, Want{Kind: w.Kind, IntervalSeconds: int(d / time.Second), Have: w.Have})
			}
		}
		c.mu.Unlock()
	}
	return &out, err
}

// ReportTask tells the platform how a task is going. A 409 (the platform already has a finished result) is not an error: the
// agent has nothing more to do about that task.
func (c *Client) ReportTask(ctx context.Context, taskID string, report Report) error {
	err := c.do(ctx, "/api/agent/tasks/"+url.PathEscape(taskID)+"/result", report, true, nil)
	var se *StatusError
	if errors.As(err, &se) && se.Status == http.StatusConflict {
		return nil
	}
	return err
}

// MachineTaskRunResultPath is where the result of a run of a task definition is sent.
const MachineTaskRunResultPath = "/api/agent/v1/machine-task-runs/result"

// ReportMachineTaskRun tells the platform how a run of a task definition ended. A 409 (the platform already has its result) is not an error.
func (c *Client) ReportMachineTaskRun(ctx context.Context, report RunReport) error {
	err := c.PostJSON(ctx, MachineTaskRunResultPath, report, 0, nil)
	var se *StatusError
	if errors.As(err, &se) && se.Status == http.StatusConflict {
		return nil
	}
	return err
}

// RotateCredential gets a new credential; the old one stops working at once, so the caller must save the new one first thing.
func (c *Client) RotateCredential(ctx context.Context) (string, error) {
	var out struct {
		Credential string `json:"credential"`
	}
	err := c.do(ctx, "/api/agent/rotate-credential", struct{}{}, true, &out)
	return out.Credential, err
}

// do makes a call. If the platform cannot be reached (not: if it answers with a refusal), it tries the other routes, and remembers the one
// that worked.
func (c *Client) do(ctx context.Context, path string, body any, authenticated bool, out any) error {
	var lastErr error
	for _, route := range c.order() {
		attempt, cancel := context.WithTimeout(context.WithValue(ctx, routeKey{}, route), 20*time.Second)
		err := c.once(attempt, path, body, authenticated, out)
		cancel()
		var se *StatusError
		if err == nil || errors.As(err, &se) {
			// the platform answered (even if with a refusal): this route works
			c.mu.Lock()
			c.preferred = route
			c.mu.Unlock()
			return err
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	c.mu.Lock()
	c.preferred = 0 // next time start with the name again
	c.mu.Unlock()
	return lastErr
}

// Do sends a request the way the platform calls are sent: by name first, then, if the connection itself fails, by each fixed
// fallback address, remembering the route that worked. Meant for the big downloads (a new agent build, the runtime), which
// must not depend on DNS either. The caller has no per-attempt timeout here: a connection that cannot be made fails fast.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	var lastErr error
	for _, route := range c.order() {
		res, err := c.HTTP.Do(req.Clone(context.WithValue(req.Context(), routeKey{}, route)))
		if err == nil {
			c.mu.Lock()
			c.preferred = route
			c.mu.Unlock()
			return res, nil
		}
		lastErr = err
		if req.Context().Err() != nil {
			break
		}
	}
	c.mu.Lock()
	c.preferred = 0
	c.mu.Unlock()
	return nil, lastErr
}

func (c *Client) once(ctx context.Context, path string, body any, authenticated bool, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Version", c.Version)
	if authenticated {
		req.Header.Set("Authorization", "Bearer "+c.Credential)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(data))
		}
		return &StatusError{Status: res.StatusCode, Message: e.Error}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}
