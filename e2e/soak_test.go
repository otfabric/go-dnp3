// SPDX-License-Identifier: MIT

package e2e

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/client"
	"github.com/otfabric/go-dnp3/server"
)

// TestSoak runs a client and an outstation over loopback TCP under a
// steady load for DNP3_SOAK_DURATION (make soak; weekly for an hour in
// extended.yml), and checks that what they hold stays flat. Without
// DNP3_SOAK_DURATION it is skipped.
//
// Load, all at once: the outstation's points change every millisecond
// (events of three classes, polled by the automatic event poll and by
// unsolicited responses), the master runs integrity polls, direct and
// select-before-operate controls, octet string writes, LAN time
// synchronizations and a file read in a loop, and every 5 seconds the
// outstation drops the connection (CloseConnections), so that the master
// reconnects (WithReconnect) and repeats what is safe to repeat
// (WithRetry).
//
// Method: the run is divided into ten windows (at least 5 s each). At the
// end of each window the load pauses, the master's connection is waited
// for and a READ answered, two collections run, and a checkpoint records
// the live heap (runtime.MemStats.HeapAlloc), the goroutines and the open
// file descriptors (/proc/self/fd, /dev/fd on darwin). A sampler records
// the peak HeapInuse of each window every 100 ms. The first window is the
// warm-up: its checkpoint is the baseline. Tolerances:
//
//   - goroutines and file descriptors: exactly the baseline at every
//     checkpoint, waited for for up to 10 s (a connection being torn down
//     is let go); a leak per reconnect or per request grows them by
//     hundreds over a run.
//   - retained heap: the last checkpoint at most the baseline plus 1 MiB
//     and 25 %; the outstation's buffers are bounded by its event limits
//     and the master keeps nothing per request, so the live heap is
//     about half a MiB and moves by tens of KiB between checkpoints (a
//     10-minute run on darwin/arm64, Go 1.27.5: 1.9 million requests,
//     baseline 526 KB, last 554 KB, highest 561 KB; 20 goroutines and 9
//     file descriptors at every checkpoint; peak heap in use 4.4 to
//     5.3 MB).
//   - peak heap: the peak of the last window at most that of the first
//     load window plus 4 MiB and 50 %; the peak depends on when the
//     collector runs, so it is noisier than the retained heap.
//
// Each checkpoint and the peaks are logged, so that a failure shows the
// trend and not one number.
func TestSoak(t *testing.T) {
	v := os.Getenv("DNP3_SOAK_DURATION")
	if v == "" {
		t.Skip("set DNP3_SOAK_DURATION (make soak) to run the soak test")
	}
	duration, err := time.ParseDuration(v)
	if err != nil || duration <= 0 {
		t.Fatalf("DNP3_SOAK_DURATION %q: %v", v, err)
	}
	const windows = 10
	window := max(duration/windows, 5*time.Second)

	files := newMemFS()
	files.files["/data.bin"] = bytes.Repeat([]byte("soak "), 2000)
	srv, err := server.New(server.WithMasters(1), server.WithHandler(&executions{}),
		server.WithFileServer(files), server.WithUnsolicited(server.Unsolicited{Classes: []server.Class{1, 2, 3}}))
	if err != nil {
		t.Fatal(err)
	}
	db := srv.Database()
	for i := range uint32(50) {
		_ = db.AddBinaryInput(i, server.PointConfig{Class: 1}, app.Binary{Flags: app.FlagOnline})
		_ = db.AddAnalogInput(i, server.PointConfig{Class: 2}, app.Analog{Flags: app.FlagOnline})
		_ = db.AddCounter(i, server.PointConfig{Class: 3}, app.Counter{Flags: app.FlagOnline})
	}
	_ = db.AddBinaryOutput(0, server.PointConfig{}, app.Binary{Flags: app.FlagOnline})
	_ = db.Add(server.OctetString, 0, server.PointConfig{}, app.OctetString{Data: []byte("x")})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() { defer close(served); _ = srv.Serve(l) }()
	defer func() { _ = srv.Close(); <-served }()

	var handled atomic.Int64
	c, err := client.New(l.Addr().String(),
		client.WithHandler(soakHandler{&handled}),
		client.WithResponseTimeout(2*time.Second),
		client.WithReconnect(client.Reconnect{MinDelay: 10 * time.Millisecond, MaxDelay: 100 * time.Millisecond}),
		client.WithRetry(client.Retry{Attempts: 3, Backoff: 20 * time.Millisecond}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Connect(ctx(t)); err != nil {
		t.Fatal(err)
	}

	// pause is held for reading by the load and for writing by a
	// checkpoint.
	var pause sync.RWMutex
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var requests, failures atomic.Int64
	var mu sync.Mutex
	var unexpected []error
	loop := func(f func(i int) error) {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				pause.RLock()
				err := f(i)
				pause.RUnlock()
				requests.Add(1)
				if err != nil {
					failures.Add(1)
					// A dropped connection fails what was under way with
					// the errors of expectedUnderChaos (a file read with a
					// handle the outstation closed with the connection: a
					// dnp3.FileError); anything else is a fault.
					if !expectedUnderChaos(err) && !errors.Is(err, dnp3.ErrBusy) {
						mu.Lock()
						unexpected = append(unexpected, err)
						mu.Unlock()
					}
					time.Sleep(10 * time.Millisecond) // the reconnect's pace, not a wait for an event
				}
			}
		})
	}
	tick := func(d time.Duration, f func(i int)) {
		wg.Go(func() {
			tk := time.NewTicker(d)
			defer tk.Stop()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				case <-tk.C:
				}
				pause.RLock()
				f(i)
				pause.RUnlock()
			}
		})
	}
	tick(time.Millisecond, func(i int) {
		x := uint32(i % 50)
		_ = db.UpdateBinaryInput(x, app.Binary{Value: i%2 == 0, Flags: app.FlagOnline})
		_ = db.UpdateAnalogInput(x, app.Analog{Value: float64(i), Flags: app.FlagOnline})
		_ = db.UpdateCounter(x, app.Counter{Value: uint32(i), Flags: app.FlagOnline})
	})
	tick(5*time.Second, func(int) { srv.CloseConnections() })
	loop(func(int) error {
		rctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := c.IntegrityPoll(rctx)
		return err
	})
	loop(func(i int) error {
		rctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var err error
		switch i % 5 {
		case 0:
			_, err = c.Operate(rctx, client.DirectOperate, client.CROB(0, app.OpLatchOn, 0, 0))
		case 1:
			_, err = c.Operate(rctx, client.SelectBeforeOperate, client.CROB(0, app.OpLatchOff, 0, 0))
		case 2:
			_, err = c.Write(rctx, app.Ranged(app.GV(110, 4), 0, app.OctetString{Data: []byte{'s', 'o', 'a', byte(i)}}))
		case 3:
			err = c.SyncTime(rctx, client.TimeSyncLAN)
		default:
			_, err = c.ReadFile(rctx, "/data.bin", io.Discard, client.FileOptions{})
		}
		return err
	})

	type sample struct {
		heap, goroutines, fds int
		peak                  uint64
		requests              int64
	}
	var peak atomic.Uint64
	samplerDone := make(chan struct{})
	go func() {
		defer close(samplerDone)
		tk := time.NewTicker(100 * time.Millisecond)
		defer tk.Stop()
		var ms runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
			}
			runtime.ReadMemStats(&ms)
			for p := peak.Load(); ms.HeapInuse > p && !peak.CompareAndSwap(p, ms.HeapInuse); p = peak.Load() {
			}
		}
	}()
	checkpoint := func() sample {
		pause.Lock()
		defer pause.Unlock()
		// The master is connected and the outstation answers.
		deadline := time.Now().Add(30 * time.Second)
		for {
			rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, err := c.Read(rctx, app.AllObjects(app.GV(1, 0)))
			cancel()
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("no READ answered within 30 s at a checkpoint: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
		var ms runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&ms)
		return sample{heap: int(ms.HeapAlloc), goroutines: runtime.NumGoroutine(), fds: openFDs(t),
			peak: peak.Swap(0), requests: requests.Load()}
	}
	settled := func(base sample, s sample) sample {
		// A connection being torn down is let go for up to 10 s.
		deadline := time.Now().Add(10 * time.Second)
		for (s.goroutines != base.goroutines || s.fds != base.fds) && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
			s.goroutines, s.fds = runtime.NumGoroutine(), openFDs(t)
		}
		return s
	}

	var samples []sample
	start := time.Now()
	for w := range windows {
		time.Sleep(time.Until(start.Add(time.Duration(w+1) * window)))
		s := checkpoint()
		if w > 0 {
			s = settled(samples[0], s)
		}
		samples = append(samples, s)
		t.Logf("window %d (%v): heap %d, peak heap in use %d, goroutines %d, fds %d, requests %d (failed %d), measurements %d",
			w, time.Since(start).Round(time.Second), s.heap, s.peak, s.goroutines, s.fds, s.requests, failures.Load(), handled.Load())
	}
	close(stop)
	wg.Wait()
	<-samplerDone

	mu.Lock()
	for _, err := range unexpected[:min(len(unexpected), 10)] {
		t.Errorf("unexpected failure: %v", err)
	}
	mu.Unlock()
	base, last := samples[0], samples[len(samples)-1]
	for i, s := range samples[1:] {
		if s.goroutines != base.goroutines || s.fds != base.fds {
			t.Errorf("window %d: %d goroutines and %d file descriptors, baseline %d and %d", i+1, s.goroutines, s.fds, base.goroutines, base.fds)
		}
	}
	if limit := base.heap + max(base.heap/4, 0) + 1<<20; last.heap > limit {
		t.Errorf("retained heap %d at the end, baseline %d, limit %d", last.heap, base.heap, limit)
	}
	if limit := samples[1].peak + samples[1].peak/2 + 4<<20; last.peak > limit {
		t.Errorf("peak heap in use %d in the last window, %d in the first load window, limit %d", last.peak, samples[1].peak, limit)
	}
	if n := last.requests - base.requests; n < int64(windows-1) {
		t.Errorf("%d requests after the warm-up: the load did not run", n)
	}
	heaps := make([]int, len(samples))
	for i, s := range samples {
		heaps[i] = s.heap
	}
	t.Logf("retained heap: baseline %d, last %d, lowest %d, highest %d", base.heap, last.heap, slices.Min(heaps), slices.Max(heaps))
}

// soakHandler counts the measurements and keeps none.
type soakHandler struct{ n *atomic.Int64 }

func (h soakHandler) HandleMeasurements(_ client.ResponseInfo, ms []client.Measurement) {
	h.n.Add(int64(len(ms)))
}

// openFDs returns the number of open file descriptors of the process.
func openFDs(t *testing.T) int {
	t.Helper()
	for _, dir := range []string{"/proc/self/fd", "/dev/fd"} {
		if es, err := os.ReadDir(dir); err == nil {
			return len(es)
		}
	}
	t.Fatal("no /proc/self/fd or /dev/fd to count file descriptors")
	return 0
}
