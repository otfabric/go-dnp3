// SPDX-License-Identifier: MIT

// Command stream runs DNP3 over a byte stream that the application opens,
// as it would a serial port: the outstation serves it with ServeConn, the
// master runs over it with WithStream. Here the two ends of an in-memory
// pipe stand in for the two ends of a serial line.
//
//	go run ./examples/stream
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/client"
	"github.com/otfabric/go-dnp3/server"
)

func main() {
	// A serial port opened with a package of your choice is an
	// io.ReadWriteCloser, as each end of this pipe is.
	outstationEnd, masterEnd := net.Pipe()

	srv, err := server.New()
	if err != nil {
		log.Fatal(err)
	}
	_ = srv.Database().AddBinaryInput(0, server.PointConfig{}, app.Binary{Value: true, Flags: app.FlagOnline})
	go func() { _ = srv.ServeConn(outstationEnd, nil) }()
	defer func() { _ = srv.Close() }()

	// The master's stream opener is called to connect, and again to
	// reconnect: a serial port would be opened here.
	opened := false
	open := func(context.Context) (io.ReadWriteCloser, net.Addr, error) {
		if opened {
			return nil, nil, fmt.Errorf("the line was opened once")
		}
		opened = true
		return masterEnd, nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// With WithStream the address is only a name, for logs and metrics.
	c, err := client.Dial(ctx, "serial line", client.WithStream(open))
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	res, err := c.Read(ctx, app.AllObjects(app.G1V0))
	if err != nil {
		log.Fatal(err)
	}
	ms := res.Measurements()
	if len(ms) != 1 || !ms[0].Value.(app.Binary).Value {
		log.Fatalf("read over the stream: %v", ms)
	}
	fmt.Printf("master over a stream: binary input 0 = %v\n", ms[0].Value.(app.Binary).Value)
}
