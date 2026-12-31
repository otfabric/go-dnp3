// SPDX-License-Identifier: MIT

// Command sync shows Client.Sync: the master's Handler keeps what the
// outstation reports, and after Connect, Sync waits until the Handler has
// been given the startup sequence's integrity poll. The application has
// every value in hand without an integrity poll of its own.
//
//	go run ./examples/sync
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/client"
	"github.com/otfabric/go-dnp3/server"
)

// image is what the master knows of the outstation's points, kept up to
// date by its Handler.
type image struct {
	mu     sync.Mutex
	values map[string]any
}

func (im *image) Handle(_ client.ResponseInfo, ms []client.Measurement) {
	im.mu.Lock()
	defer im.mu.Unlock()
	for _, m := range ms {
		im.values[fmt.Sprintf("%d.%d", m.GV.Group(), m.Index)] = m.Value
	}
}

func main() {
	srv, err := server.New()
	if err != nil {
		log.Fatal(err)
	}
	db := srv.Database()
	_ = db.AddBinaryInput(0, server.PointConfig{}, app.Binary{Value: true, Flags: app.FlagOnline})
	_ = db.AddCounter(0, server.PointConfig{}, app.Counter{Value: 42, Flags: app.FlagOnline})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	im := &image{values: map[string]any{}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// The default startup sequence runs an integrity poll; its response
	// goes to the Handler, which runs on a goroutine of its own.
	c, err := client.Dial(ctx, ln.Addr().String(), client.WithHandler(client.HandlerFunc(im.Handle)))
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	// Dial has returned, but the Handler may not have run yet. Sync waits
	// until it has returned from everything queued before the call.
	if err := c.Sync(ctx); err != nil {
		log.Fatal(err)
	}

	im.mu.Lock()
	defer im.mu.Unlock()
	bi, ok1 := im.values["1.0"].(app.Binary)
	cnt, ok2 := im.values["20.0"].(app.Counter)
	if !ok1 || !ok2 || !bi.Value || cnt.Value != 42 {
		log.Fatalf("after Sync the handler has %v", im.values)
	}
	fmt.Printf("after Sync: binary input 0 = %v, counter 0 = %d\n", bi.Value, cnt.Value)
}
