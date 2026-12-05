// SPDX-License-Identifier: MIT

package logx

import (
	"bytes"
	"runtime"
	"strconv"
)

// GoID returns the number of the calling goroutine, as runtime.Stack
// prints it: Close uses it not to wait for the goroutine it is called on.
func GoID() uint64 {
	var buf [64]byte
	b := buf[:runtime.Stack(buf[:], false)]
	b = bytes.TrimPrefix(b, []byte("goroutine "))
	if i := bytes.IndexByte(b, ' '); i > 0 {
		b = b[:i]
	}
	id, _ := strconv.ParseUint(string(b), 10, 64)
	return id
}
