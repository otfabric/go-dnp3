// SPDX-License-Identifier: MIT

// Command group runs two outstations behind one TCP port: a server.Group
// routes each frame by its destination link address, as several devices
// share a line or a gateway shares a port. A master talks to each by its
// address.
//
//	go run ./examples/group
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/client"
	"github.com/otfabric/go-dnp3/link"
	"github.com/otfabric/go-dnp3/server"
)

func main() {
	// Two outstations, link addresses 10 and 11, each with its own data.
	feeder := map[link.Address]float32{10: 11.5, 11: 12.5}
	var servers []*server.Server
	for _, a := range []link.Address{10, 11} {
		srv, err := server.New(server.WithAddress(a))
		if err != nil {
			log.Fatal(err)
		}
		_ = srv.Database().AddAnalogInput(0, server.PointConfig{StaticVariation: 5}, app.Analog{Value: float64(feeder[a]), Flags: app.FlagOnline})
		servers = append(servers, srv)
	}
	g, err := server.NewGroup(servers...)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go func() { _ = g.Serve(ln) }()
	defer func() { _ = g.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, a := range []link.Address{10, 11} {
		c, err := client.Dial(ctx, ln.Addr().String(), client.WithAddresses(1, a))
		if err != nil {
			log.Fatal(err)
		}
		res, err := c.Read(ctx, app.AllObjects(app.G30V0))
		_ = c.Close()
		if err != nil {
			log.Fatal(err)
		}
		ms := res.Measurements()
		if len(ms) != 1 || ms[0].Value.(app.Analog).Value != float64(feeder[a]) {
			log.Fatalf("outstation %d: %v", a, ms)
		}
		fmt.Printf("outstation %d: analog input 0 = %v\n", a, ms[0].Value.(app.Analog).Value)
	}
}
