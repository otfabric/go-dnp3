// SPDX-License-Identifier: MIT

package logx

import (
	"fmt"
	"strings"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/link"
)

// A log entry describes a fragment or a frame by an allowlist of its
// header fields, never by the value itself or its String: a fragment's
// objects and a frame's user data may hold secrets (the password and key
// of a file authentication object, the key of a file command), and none
// of them is handed to the application's logger.

// Fragment describes f for a log entry from its function code, control
// octet, internal indications (responses) and number of object headers,
// for example "RESPONSE FIR FIN seq=3 iin=DEVICE_RESTART headers=2". No
// object, and nothing read from one, is part of it.
func Fragment(f *app.Fragment) string {
	if f == nil {
		return "<nil>"
	}
	fn, ctl, iin, headers := f.Function, f.Control, f.IIN, len(f.Headers)
	s := fn.String() + " " + ctl.String()
	if fn.IsResponse() && iin != 0 {
		s += " iin=" + iin.String()
	}
	return fmt.Sprintf("%s headers=%d", s, headers)
}

// Frame describes f for a log entry from its function, control bits,
// addresses and length of user data, for example
// "PRI CONFIRMED_USER_DATA dir fcb fcv 1024->1 len=17". No octet of the
// user data is part of it.
func Frame(f *link.Frame) string {
	if f == nil {
		return "<nil>"
	}
	fn, dir, fcb, fcv, dfc, src, dest, n := f.Function, f.Dir, f.FCB, f.FCV, f.DFC, f.Src, f.Dest, len(f.Data)
	var sb strings.Builder
	if fn.Primary() {
		sb.WriteString("PRI ")
	} else {
		sb.WriteString("SEC ")
	}
	sb.WriteString(fn.String())
	if dir {
		sb.WriteString(" dir")
	}
	if fn.Primary() && fcb {
		sb.WriteString(" fcb")
	}
	if fn.Primary() && fcv {
		sb.WriteString(" fcv")
	}
	if !fn.Primary() && dfc {
		sb.WriteString(" dfc")
	}
	fmt.Fprintf(&sb, " %d->%d len=%d", src, dest, n)
	return sb.String()
}
