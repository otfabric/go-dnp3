// SPDX-License-Identifier: MIT

package secauth

import (
	"errors"
	"fmt"
	"strings"
)

// Role is the role of a secure authentication user: the User Role of IEEE
// 1815-2012 Table 7-12 (the User Status Change object g120v10 carries the
// same values). The role says which of the permissions of the table the
// user has; [Role.Permissions] returns them.
//
// The values 0..6 are the standard roles, 32 768 is SINGLEUSER, 7..32 767
// are reserved for future use and 32 769..65 535 are private, "defined by
// external agreement" (Table 7-12, reproduced as Table 2-2 of EPRI report
// 3002003736). This package knows the permissions of the standard roles and
// of SINGLEUSER only: a reserved or private role has none it could grant.
//
// The zero Role is VIEWER, the value 0 of the table.
type Role uint16

// The roles of IEEE 1815-2012 Table 7-12.
const (
	RoleViewer    Role = 0 // VIEWER: monitor data
	RoleOperator  Role = 1 // OPERATOR: monitor data, operate controls
	RoleEngineer  Role = 2 // ENGINEER
	RoleInstaller Role = 3 // INSTALLER
	RoleSecAdm    Role = 4 // SECADM: security administrator
	RoleSecAud    Role = 5 // SECAUD: security auditor
	RoleRBACMnt   Role = 6 // RBACMNT: role-based access control maintainer
	// RoleSingleUser is SINGLEUSER, which has every permission of the
	// table. EPRI report 3002003736 (2.6.3) recommends that it not be the
	// default role of users; package server never assigns it by itself.
	RoleSingleUser Role = 32768
)

// ErrRoleNotSupported is the error of a role whose permissions this package
// does not know: a reserved role (7..32 767) or a private one (32 769..65
// 535). Such a role grants nothing.
var ErrRoleNotSupported = errors.New("secauth: role not supported")

// Reserved reports whether r is reserved for future use (7..32 767).
func (r Role) Reserved() bool { return r > RoleRBACMnt && r < RoleSingleUser }

// Private reports whether r is in the private range (32 769..65 535),
// defined by external agreement.
func (r Role) Private() bool { return r > RoleSingleUser }

// String returns the role's name in Table 7-12, for example "OPERATOR";
// "RESERVED(7)" or "PRIVATE(40000)" for the other values.
func (r Role) String() string {
	switch r {
	case RoleViewer:
		return "VIEWER"
	case RoleOperator:
		return "OPERATOR"
	case RoleEngineer:
		return "ENGINEER"
	case RoleInstaller:
		return "INSTALLER"
	case RoleSecAdm:
		return "SECADM"
	case RoleSecAud:
		return "SECAUD"
	case RoleRBACMnt:
		return "RBACMNT"
	case RoleSingleUser:
		return "SINGLEUSER"
	}
	if r.Reserved() {
		return fmt.Sprintf("RESERVED(%d)", uint16(r))
	}
	return fmt.Sprintf("PRIVATE(%d)", uint16(r))
}

// Permissions returns the permissions of IEEE 1815-2012 Table 7-12 the role
// has. A reserved or private role returns no permissions and an error
// wrapping [ErrRoleNotSupported].
func (r Role) Permissions() (Permissions, error) {
	switch r {
	case RoleViewer:
		return PermMonitorData, nil
	case RoleOperator:
		return PermMonitorData | PermOperateControls, nil
	case RoleEngineer:
		return PermMonitorData | PermFileRead | PermFileWrite | PermFileDelete | PermChangeConfig | PermLocalLogin, nil
	case RoleInstaller:
		return PermMonitorData | PermFileRead | PermFileWrite | PermChangeConfig | PermChangeCode | PermLocalLogin, nil
	case RoleSecAdm:
		return PermChangeSecurityConfig | PermChangeSecurityRoles | PermChangeCode | PermLocalLogin, nil
	case RoleSecAud:
		return PermMonitorData | PermFileRead | PermLocalLogin, nil
	case RoleRBACMnt:
		return PermMonitorData | PermFileDelete | PermChangeConfig | PermChangeSecurityRoles, nil
	case RoleSingleUser:
		return PermAll, nil
	}
	return 0, fmt.Errorf("%w: %s", ErrRoleNotSupported, r)
}

// Permissions is a set of the permissions of IEEE 1815-2012 Table 7-12, one
// bit per column (Transfer data files split into read, write and delete,
// Change security config into the whole and "Roles only").
//
// The table names the permissions; it does not say which function codes,
// objects or points each covers, and the 2011 draft of SAv5 (Table A-11)
// calls their interpretation "a local issue". What package server maps to
// them is documented there.
type Permissions uint16

// The permissions of Table 7-12.
const (
	// PermMonitorData is "Monitor data".
	PermMonitorData Permissions = 1 << iota
	// PermOperateControls is "Operate controls".
	PermOperateControls
	// PermFileRead, PermFileWrite and PermFileDelete are "Transfer data
	// files" R, W and D.
	PermFileRead
	PermFileWrite
	PermFileDelete
	// PermChangeConfig is "Change config".
	PermChangeConfig
	// PermChangeSecurityConfig is "Change security config" Yes: the whole
	// security configuration. A role that has it also has
	// PermChangeSecurityRoles.
	PermChangeSecurityConfig
	// PermChangeSecurityRoles is "Change security config" Roles only, the
	// permission of RBACMNT: the part of the security configuration that
	// assigns roles.
	PermChangeSecurityRoles
	// PermChangeCode is "Change code".
	PermChangeCode
	// PermLocalLogin is "Local login".
	PermLocalLogin

	// PermAll is every permission: SINGLEUSER.
	PermAll = PermMonitorData | PermOperateControls | PermFileRead | PermFileWrite | PermFileDelete |
		PermChangeConfig | PermChangeSecurityConfig | PermChangeSecurityRoles | PermChangeCode | PermLocalLogin
)

// Has reports whether p includes every permission of q.
func (p Permissions) Has(q Permissions) bool { return p&q == q }

var permissionNames = [...]string{
	"monitor-data", "operate-controls", "file-read", "file-write", "file-delete",
	"change-config", "change-security-config", "change-security-roles", "change-code", "local-login",
}

// String lists the permissions, for example "monitor-data|operate-controls";
// "none" for the empty set. Bits outside the table are shown as a number.
func (p Permissions) String() string {
	if p == 0 {
		return "none"
	}
	var names []string
	for i, n := range permissionNames {
		if p&(1<<i) != 0 {
			names = append(names, n)
		}
	}
	if rest := p &^ PermAll; rest != 0 {
		names = append(names, fmt.Sprintf("0x%x", uint16(rest)))
	}
	return strings.Join(names, "|")
}
