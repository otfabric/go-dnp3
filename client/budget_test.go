// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
)

// TestListDirectoryMemory: what ListDirectory allocates and keeps for the
// largest listings an outstation can send, against the documented bound
// (LIMITATIONS.md "Directory listings up to 16 MiB"; maxDirectory: what
// the listing and its decoded entries keep stays within twice the bound).
// Two listings: one that goes on for ever in blocks of 65 000 octets,
// refused at the bound, and the longest one accepted, of entries with
// one-octet names, the most entries for the octets, decoded and returned.
//
// Method: each listing is read three times, each run after two
// collections; allocated is the TotalAlloc difference of the call
// (the scripted outstation in this process included), retained the
// HeapAlloc difference after two more collections with the result still
// referenced. The test reports the median and the highest run and asserts
// the bounds on the highest. Measured on darwin/arm64, Go 1.27: see the
// log of -v.
func TestListDirectoryMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("reads 16 MiB listings; not in -short")
	}
	const block = 65000
	// One-octet names: 21 octets of listing and entryCost for each entry.
	tiny := app.FileDescriptor{Name: "x", Type: app.FileTypeSimple, Size: 1}
	one, err := app.AppendFileDescriptor(nil, tiny)
	if err != nil {
		t.Fatal(err)
	}
	entries := maxDirectory/(len(one)+entryCost) - 1
	longest := make([]byte, 0, entries*len(one))
	for range entries {
		longest = append(longest, one...)
	}
	for _, tc := range []struct {
		name string
		// content returns block b of the listing and whether it is the
		// last.
		content func(b uint32) ([]byte, bool)
		refused bool
	}{
		{"endless listing", func(uint32) ([]byte, bool) { return make([]byte, block), false }, true},
		{"longest accepted listing", func(b uint32) ([]byte, bool) {
			from := min(int(b)*block, len(longest))
			to := min(from+block, len(longest))
			return longest[from:to], to == len(longest)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newScripted(t, func(r *app.Fragment) (app.IIN, []app.Header) {
				switch r.Function {
				case app.FuncOpenFile:
					return 0, []app.Header{app.FreeFormat(app.G70V4, app.FileCommandStatus{Handle: 7, MaxBlockSize: block, RequestID: 1})}
				case app.FuncRead:
					ft := r.Headers[0].Objects[0].Value.(app.FileTransport)
					data, last := tc.content(ft.Block)
					return 0, []app.Header{app.FreeFormat(app.G70V5, app.FileTransport{Handle: 7, Block: ft.Block, Last: last, Data: data})}
				default:
				}
				return 0, []app.Header{app.FreeFormat(app.G70V4, app.FileCommandStatus{Handle: 7, RequestID: 1})}
			})
			c, err := New(s.addr, WithStartup(Startup{}), WithAutoIntegrity(false), WithMaxFragment(block+64))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			if err := c.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			const runs = 3
			var allocated, retained []float64
			for range runs {
				var before, after, kept runtime.MemStats
				runtime.GC()
				runtime.GC()
				runtime.ReadMemStats(&before)
				ds, err := c.ListDirectory(ctx, "/", FileOptions{})
				runtime.ReadMemStats(&after)
				runtime.GC()
				runtime.GC()
				runtime.ReadMemStats(&kept)
				if tc.refused != errors.Is(err, dnp3.ErrProtocol) || (!tc.refused && (err != nil || len(ds) != entries)) {
					t.Fatalf("%d entries, %v; want refused %t, else %d entries", len(ds), err, tc.refused, entries)
				}
				allocated = append(allocated, float64(after.TotalAlloc-before.TotalAlloc))
				retained = append(retained, float64(int64(kept.HeapAlloc)-int64(before.HeapAlloc)))
				runtime.KeepAlive(ds)
			}
			slices.Sort(allocated)
			slices.Sort(retained)
			t.Logf("allocated: median %.0f, highest %.0f octets (%.1f and %.1f times the bound); retained with the result: median %.0f, highest %.0f octets (%.2f times the bound)",
				allocated[runs/2], allocated[runs-1], allocated[runs/2]/maxDirectory, allocated[runs-1]/maxDirectory,
				retained[runs/2], retained[runs-1], retained[runs-1]/maxDirectory)
			if limit := float64(2 * maxDirectory); retained[runs-1] > limit {
				t.Errorf("the listing keeps %.0f octets, beyond twice the bound (%.0f)", retained[runs-1], limit)
			}
			// What it allocates in all: the listing's buffer as it grows
			// (up to twice its length, and the copies before), the blocks
			// as the transport, the application layer and the file
			// transfer each hold them once, and the decoded entries.
			if limit := float64(6 * maxDirectory); allocated[runs-1] > limit {
				t.Errorf("reading the listing allocated %.0f octets, beyond six times the bound (%.0f)", allocated[runs-1], limit)
			}
		})
	}
}
