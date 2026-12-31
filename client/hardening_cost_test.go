// SPDX-License-Identifier: MIT

package client

import (
	"errors"
	"testing"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
)

// emptyHeaders returns n object headers g30v1 q=0x07 with a count of 0:
// 4 octets each, decoded to one app.Header without objects.
func emptyHeaders(n int) []byte {
	b := make([]byte, 0, 4*n)
	for range n {
		b = append(b, 30, 1, 0x07, 0)
	}
	return b
}

// TestHardeningCostOfHeaders: a fragment counts headerCost for each object
// header it decodes to, objects or not, so that a fragment of headers
// without objects counts what its decoded headers keep, not its octets.
func TestHardeningCostOfHeaders(t *testing.T) {
	raw := frag(ctl(true, true, false, 0), app.FuncResponse, 0, emptyHeaders(511)) // 2048 octets
	f, err := app.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2048 || len(f.Headers) != 511 {
		t.Fatalf("%d octets, %d headers", len(raw), len(f.Headers))
	}
	if got, want := fragmentCost(f, raw), 511*headerCost; got != want {
		t.Fatalf("511 headers without objects: cost %d, want %d", got, want)
	}
	// Objects and headers both count.
	f.Headers[0].Objects = make([]app.Object, 100)
	if got, want := fragmentCost(f, raw), 511*headerCost+100*objectCost; got != want {
		t.Fatalf("511 headers, 100 objects: cost %d, want %d", got, want)
	}
}

// TestHardeningMaxResponseCountsHeaders: WithMaxResponse bounds a response
// of fragments that hold only headers without objects by what their
// decoded headers keep: with a limit of 64 KiB the third fragment of 511
// headers abandons the response with dnp3.ErrProtocol, where their 2048
// octets each would let ten through.
func TestHardeningMaxResponseCountsHeaders(t *testing.T) {
	const n = 10
	o := newSpecOutstation(t, func(req specFrag) [][]byte {
		seq := req.f.Control.Seq
		var out [][]byte
		for i := range n {
			out = append(out, frag(ctl(i == 0, i == n-1, false, seq+uint8(i)), app.FuncResponse, 0, emptyHeaders(511)))
		}
		return out
	})
	c := specDial(t, o, append([]Option{WithMaxResponse(64 << 10)}, specQuiet...)...)
	res, err := c.Read(testCtx(t), app.ClassHeaders(0)...)
	if !errors.Is(err, dnp3.ErrProtocol) {
		t.Fatalf("Read: %v, want dnp3.ErrProtocol", err)
	}
	if res == nil || len(res.Fragments) != 2 {
		t.Fatalf("result %v: want the 2 fragments taken", res)
	}
}
