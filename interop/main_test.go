//go:build interop

// SPDX-License-Identifier: MIT

package interop

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// TestMain runs the suite and, when DNP3_INTEROP_RESULTS names a file,
// writes the results of the run there (interop-result-v1).
func TestMain(m *testing.M) {
	start := time.Now()
	code := m.Run()
	if path := os.Getenv("DNP3_INTEROP_RESULTS"); path != "" {
		if err := writeResults(path, start); err != nil {
			fmt.Fprintf(os.Stderr, "write the results to %s: %v\n", path, err)
			code = 1
		}
	}
	os.Exit(code)
}
