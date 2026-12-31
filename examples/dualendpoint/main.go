// SPDX-License-Identifier: MIT

// Command dualendpoint shows the master's dual end point (IEEE 1815-2012
// 13.2.3.1.3) with client.WithDualEndpoint: the master dials the
// outstation, as without the option, and also takes the connections the
// outstation establishes to it, after checking the outstation's address.
// The master connects first; then the outstation can no longer be reached
// (a firewall in front of it, say), the connection is lost, and the master
// goes on over the connection the outstation establishes with
// DialAndServe.
//
// For an outstation that can never be reached, see the dialout example:
// client.Accept only listens.
//
//	go run ./examples/dualendpoint
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/client"
	"github.com/otfabric/go-dnp3/server"
)

func main() {
	// The outstation listens, and will also dial out.
	srv, err := server.New()
	if err != nil {
		log.Fatal(err)
	}
	_ = srv.Database().AddAnalogInput(0, server.PointConfig{StaticVariation: 5}, app.Analog{Value: 50.5, Flags: app.FlagOnline})
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go func() { _ = srv.Serve(srvLn) }()
	defer func() { _ = srv.Close() }()

	// The master's end point, where the outstation connects. allow
	// validates the outstation's address (13.2.3.1.4 b).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	var taken atomic.Int32
	allow := func(remote net.Addr) bool {
		ok := remote.(*net.TCPAddr).IP.IsLoopback()
		if ok {
			taken.Add(1)
		}
		return ok
	}
	c, err := client.New(srvLn.Addr().String(), client.WithDualEndpoint(ln, allow),
		client.WithReconnect(client.Reconnect{MinDelay: 50 * time.Millisecond}))
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		log.Fatal(err)
	}
	read := func(how string) {
		for {
			res, err := c.Read(ctx, app.AllObjects(app.G30V0))
			if err == nil {
				ms := res.Measurements()
				if len(ms) != 1 || ms[0].Value.(app.Analog).Value != 50.5 {
					log.Fatalf("%s: %v", how, ms)
				}
				fmt.Printf("%s: analog input 0 = %v\n", how, ms[0].Value.(app.Analog).Value)
				return
			}
			if ctx.Err() != nil {
				log.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	read("over the master's connection")

	// The outstation dials its master whenever it has no connection; it
	// does not while the master is connected.
	go func() { _ = srv.DialAndServe(ctx, ln.Addr().String(), server.Redial{MinDelay: 50 * time.Millisecond}) }()

	// The outstation becomes unreachable and the connection is lost.
	_ = srvLn.Close()
	srv.CloseConnections()
	read("over the outstation's connection")
	if taken.Load() == 0 {
		log.Fatal("the master did not take the outstation's connection")
	}
}
