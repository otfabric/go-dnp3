// SPDX-License-Identifier: MIT

package client

import (
	"errors"
	"slices"
	"testing"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
)

// TestHardeningSelectIINOfEveryFragment: IEEE 1815-2012 clause 4.4.4.3
// Rule 8 (p. 51): the master shall not issue the OPERATE when IIN2.0, 2.1,
// 2.2 or 2.4 is set in the SELECT response. A response in two fragments
// whose first sets the bit and whose last does not is such a response: the
// OPERATE is not sent and Operate fails with a *dnp3.IINError carrying
// the bit.
func TestHardeningSelectIINOfEveryFragment(t *testing.T) {
	cmds := []Command{CROB(0, app.OpLatchOn, 0, 0), SetPoint(0, 5)}
	hs, err := commandHeaders(cmds)
	if err != nil {
		t.Fatal(err)
	}
	for _, bit := range []app.IIN{app.IINNoFuncCodeSupport, app.IINObjectUnknown, app.IINParameterError, app.IINAlreadyExecuting} {
		t.Run(bit.String(), func(t *testing.T) {
			o := newSpecOutstation(t, func(req specFrag) [][]byte {
				seq := req.f.Control.Seq
				if req.f.Function != app.FuncSelect {
					return [][]byte{hardeningEncode(t, &app.Fragment{Control: ctl(true, true, false, seq), Function: app.FuncResponse, Headers: hs})}
				}
				return [][]byte{
					hardeningEncode(t, &app.Fragment{Control: ctl(true, false, false, seq), Function: app.FuncResponse, IIN: bit, Headers: hs[:1]}),
					hardeningEncode(t, &app.Fragment{Control: ctl(false, true, false, app.NextSeq(seq)), Function: app.FuncResponse, Headers: hs[1:]}),
				}
			})
			c := specDial(t, o, specQuiet...)
			_, err := c.Operate(testCtx(t), SelectBeforeOperate, cmds...)
			var ie *dnp3.IINError
			if !errors.As(err, &ie) || ie.IIN&bit == 0 || ie.Function != app.FuncSelect {
				t.Fatalf("Operate: %v, want an IINError of the SELECT with %s", err, bit)
			}
			if slices.Contains(o.requests(), app.FuncOperate) {
				t.Fatalf("OPERATE sent after a SELECT response with %s: %v", bit, o.requests())
			}
		})
	}
}

// TestHardeningReadIINOfEveryFragment: the error indications of a
// multi-fragment response are those of every fragment: a READ whose first
// fragment sets IIN2.1 fails with a *dnp3.IINError, the fragments
// returned, as a single fragment with IIN2.1 does.
func TestHardeningReadIINOfEveryFragment(t *testing.T) {
	o := newSpecOutstation(t, func(req specFrag) [][]byte {
		seq := req.f.Control.Seq
		return [][]byte{
			frag(ctl(true, false, false, seq), app.FuncResponse, app.IINObjectUnknown, event0),
			frag(ctl(false, true, false, seq+1), app.FuncResponse, app.IINDeviceTrouble, event1),
		}
	})
	c := specDial(t, o, specQuiet...)
	res, err := c.Read(testCtx(t), app.ClassHeaders(1)...)
	var ie *dnp3.IINError
	if !errors.As(err, &ie) || !ie.IIN.Has(app.IINObjectUnknown) {
		t.Fatalf("Read: %v, want an IINError with OBJECT_UNKNOWN", err)
	}
	if res == nil || len(res.Fragments) != 2 || !res.IIN.Has(app.IINDeviceTrouble) || res.IIN.Has(app.IINObjectUnknown) {
		t.Fatalf("result %v: want both fragments, IIN of the last", res)
	}
}

func hardeningEncode(t *testing.T, f *app.Fragment) []byte {
	t.Helper()
	b, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
