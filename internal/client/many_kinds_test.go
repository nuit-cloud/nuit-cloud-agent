package client

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type manyKinds struct{ read []string }

func (e *manyKinds) Known(string) bool { return true }
func (e *manyKinds) Collect(_ context.Context, kind string) (any, string, error) {
	e.read = append(e.read, kind)
	return map[string]string{}, "v", nil
}

// The platform asks for more than eight kinds; the limit that is left is against an answer without end.
func TestReadsSixteenKindsAndNoMore(t *testing.T) {
	var asked []string
	for i := range 20 {
		asked = append(asked, fmt.Sprintf(`{"kind":"k%d","intervalSeconds":60}`, i))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"observe":[`+strings.Join(asked, ",")+`]}`)
	}))
	defer srv.Close()
	obs := &manyKinds{}
	c, _ := New(srv.URL, "1", true)
	c.Observer = obs
	for range 2 {
		if _, err := c.CheckIn(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(obs.read) != 16 || obs.read[15] != "k15" {
		t.Errorf("read %v", obs.read)
	}
}
