// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
)

// orderMetrics records the fragments sent and received and the end of
// each request, in the order the observation goroutine delivers them.
type orderMetrics struct {
	dnp3.NopMetrics
	mu     sync.Mutex
	events []string
	done   chan struct{}
	once   sync.Once
}

func (m *orderMetrics) record(e string) {
	m.mu.Lock()
	m.events = append(m.events, e)
	m.mu.Unlock()
}

func (m *orderMetrics) OnFragmentSent(_ net.Addr, f *app.Fragment, _ int) {
	m.record("sent " + f.Function.String())
}

func (m *orderMetrics) OnFragmentReceived(_ net.Addr, f *app.Fragment, _ int) {
	m.record("received " + f.Function.String())
}

func (m *orderMetrics) OnRequest(net.Addr, uint16, app.FunctionCode) {}

func (m *orderMetrics) OnRequestDone(_ net.Addr, _ uint16, fc app.FunctionCode, _ time.Duration, _ error) {
	m.record("done " + fc.String())
	m.once.Do(func() { close(m.done) })
}

func (m *orderMetrics) OnRetry(net.Addr, uint16, app.FunctionCode, int, error) {}

// TestMetricsInProtocolOrder: the metrics of a request and its response
// reach the application in the order the protocol made them: the
// request's OnFragmentSent, the response's OnFragmentReceived, then the
// request's OnRequestDone, also when the goroutine that received the
// response is held after handing it to the request. Before v1.24.0 the
// response's OnFragmentReceived waited until that goroutine had finished
// with the fragment, and the request's OnFragmentSent until the request
// released its turn: the response could be reported after its request
// ended.
func TestMetricsInProtocolOrder(t *testing.T) {
	m := &orderMetrics{done: make(chan struct{})}
	c, _ := pipeClient(t, binaryInput0, WithMetrics(m))
	c.mu.Lock()
	c.afterAccept = func() {
		// Hold the receiving goroutine until the request has ended (or a
		// second has passed).
		select {
		case <-m.done:
		case <-time.After(time.Second):
		}
	}
	c.mu.Unlock()
	if _, err := c.IntegrityPoll(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.lane.Settle()
	m.mu.Lock()
	defer m.mu.Unlock()
	want := []string{"sent " + app.FuncRead.String(), "received " + app.FuncResponse.String(), "done " + app.FuncRead.String()}
	if !slices.Equal(m.events, want) {
		t.Errorf("metrics in the order %q, want %q", m.events, want)
	}
}
