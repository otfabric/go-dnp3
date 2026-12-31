// SPDX-License-Identifier: MIT

// Command udp runs DNP3 over UDP (IEEE 1815-2012 13.2.3.2): every link
// frame travels in a datagram. The outstation answers the address the last
// datagram came from; the master sends to the outstation's address.
//
//	go run ./examples/udp
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/client"
	"github.com/otfabric/go-dnp3/server"
)

func main() {
	srv, err := server.New()
	if err != nil {
		log.Fatal(err)
	}
	_ = srv.Database().AddCounter(0, server.PointConfig{}, app.Counter{Value: 7, Flags: app.FlagOnline})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") // production: port 20000
	if err != nil {
		log.Fatal(err)
	}
	go func() { _ = srv.ServeUDP(pc) }()
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addr := pc.LocalAddr().String()
	c, err := client.Dial(ctx, addr, client.WithStream(client.UDP(addr)))
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	res, err := c.Read(ctx, app.AllObjects(app.G20V0))
	if err != nil {
		log.Fatal(err)
	}
	ms := res.Measurements()
	if len(ms) != 1 || ms[0].Value.(app.Counter).Value != 7 {
		log.Fatalf("read over UDP: %v", ms)
	}
	fmt.Printf("master over UDP: counter 0 = %d\n", ms[0].Value.(app.Counter).Value)
}
