// SPDX-License-Identifier: MIT

package server

import "net"

// boundListener is a listener of ListenAndServe with its address.
type boundListener struct {
	l    net.Listener
	addr net.Addr
}

// boundListeners are the listeners of ListenAndServe in progress, in the
// order they began to serve. The owner's mutex guards it.
type boundListeners []boundListener

// add records l with addr; nothing when addr is nil (a listener of Serve).
func (b *boundListeners) add(l net.Listener, addr net.Addr) {
	if addr != nil {
		*b = append(*b, boundListener{l: l, addr: addr})
	}
}

// remove forgets l.
func (b *boundListeners) remove(l net.Listener) {
	for i, e := range *b {
		if e.l == l {
			*b = append((*b)[:i], (*b)[i+1:]...)
			return
		}
	}
}

// first returns the address of the listener that began first, or nil.
func (b boundListeners) first() net.Addr {
	if len(b) == 0 {
		return nil
	}
	return b[0].addr
}
