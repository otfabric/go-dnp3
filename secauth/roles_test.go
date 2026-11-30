// SPDX-License-Identifier: MIT

package secauth

import (
	"errors"
	"testing"
)

// TestRolePermissions_Table7_12: every cell of IEEE 1815-2012 Table 7-12,
// as EPRI report 3002003736 reproduces it (Table 2-2, p. 2-6). Columns:
// Monitor data, Operate controls, Transfer data files, Change config,
// Change security config, Change code, Local login.
func TestRolePermissions_Table7_12(t *testing.T) {
	type row struct {
		value            uint16
		name             string
		monitor, operate bool
		files            string // "", "R", "R/W", "R/W/D", "D"
		config           bool
		security         string // "", "Yes", "Roles only"
		code, login      bool
	}
	rows := []row{
		{0, "VIEWER", true, false, "", false, "", false, false},
		{1, "OPERATOR", true, true, "", false, "", false, false},
		{2, "ENGINEER", true, false, "R/W/D", true, "", false, true},
		{3, "INSTALLER", true, false, "R/W", true, "", true, true},
		{4, "SECADM", false, false, "", false, "Yes", true, true},
		{5, "SECAUD", true, false, "R", false, "", false, true},
		{6, "RBACMNT", true, false, "D", true, "Roles only", false, false},
		{32768, "SINGLEUSER", true, true, "R/W/D", true, "Yes", true, true},
	}
	for _, r := range rows {
		role := Role(r.value)
		if role.String() != r.name {
			t.Errorf("%d: name %q, want %q", r.value, role.String(), r.name)
		}
		var want Permissions
		set := func(on bool, p Permissions) {
			if on {
				want |= p
			}
		}
		set(r.monitor, PermMonitorData)
		set(r.operate, PermOperateControls)
		for _, c := range r.files {
			switch c {
			case 'R':
				want |= PermFileRead
			case 'W':
				want |= PermFileWrite
			case 'D':
				want |= PermFileDelete
			}
		}
		set(r.config, PermChangeConfig)
		set(r.security == "Yes", PermChangeSecurityConfig|PermChangeSecurityRoles)
		set(r.security == "Roles only", PermChangeSecurityRoles)
		set(r.code, PermChangeCode)
		set(r.login, PermLocalLogin)
		got, err := role.Permissions()
		if err != nil || got != want {
			t.Errorf("%s: %s, %v; want %s", r.name, got, err, want)
		}
		if role.Reserved() || role.Private() {
			t.Errorf("%s reported reserved or private", r.name)
		}
	}
	if p, _ := RoleSingleUser.Permissions(); p != PermAll {
		t.Errorf("SINGLEUSER: %s", p)
	}
	if RoleViewer != 0 {
		t.Error("the zero Role is not VIEWER")
	}
}

// TestRoleReservedPrivate: 7..32 767 are reserved, 32 769..65 535 private
// (Table 7-12); neither has permissions.
func TestRoleReservedPrivate(t *testing.T) {
	for _, c := range []struct {
		r                 Role
		reserved, private bool
		name              string
	}{
		{7, true, false, "RESERVED(7)"},
		{32767, true, false, "RESERVED(32767)"},
		{32769, false, true, "PRIVATE(32769)"},
		{65535, false, true, "PRIVATE(65535)"},
	} {
		if c.r.Reserved() != c.reserved || c.r.Private() != c.private || c.r.String() != c.name {
			t.Errorf("%d: reserved %v private %v %q", uint16(c.r), c.r.Reserved(), c.r.Private(), c.r.String())
		}
		p, err := c.r.Permissions()
		if p != 0 || !errors.Is(err, ErrRoleNotSupported) {
			t.Errorf("%s: %s, %v", c.r, p, err)
		}
	}
}

func TestPermissionsString(t *testing.T) {
	for p, want := range map[Permissions]string{
		0:                                    "none",
		PermMonitorData:                      "monitor-data",
		PermOperateControls | PermLocalLogin: "operate-controls|local-login",
		PermFileRead | PermFileWrite | 1<<14: "file-read|file-write|0x4000",
		PermChangeSecurityRoles:              "change-security-roles",
		PermChangeConfig | PermChangeCode:    "change-config|change-code",
		PermFileDelete | PermChangeSecurityConfig: "file-delete|change-security-config",
	} {
		if p.String() != want {
			t.Errorf("%d: %q, want %q", uint16(p), p.String(), want)
		}
	}
	if !PermAll.Has(PermOperateControls|PermFileDelete) || PermMonitorData.Has(PermMonitorData|PermOperateControls) || !PermMonitorData.Has(0) {
		t.Error("Has")
	}
}
