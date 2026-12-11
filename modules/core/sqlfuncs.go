package core

import (
	"database/sql/driver"
	"net/netip"
	"strings"
	"sync"

	"modernc.org/sqlite"
)

var registerSQLFuncsOnce sync.Once

// registerSQLFunctions installs deterministic helper functions used by the shared filter engine.
// They are registered once per process and become available to every new SQLite connection.
func registerSQLFunctions() {
	registerSQLFuncsOnce.Do(func() {
		// fsw_ip_match(stored_ip, pattern) returns 1 when the stored remote IP equals pattern
		// (canonical IPv4/IPv6 comparison, so "2001:DB8::1" equals "2001:db8:0::1") or lies inside
		// pattern when pattern is a CIDR prefix. Unparseable stored values never match.
		_ = sqlite.RegisterDeterministicScalarFunction("fsw_ip_match", 2,
			func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
				stored, _ := args[0].(string)
				pattern, _ := args[1].(string)
				if ipMatches(stored, pattern) {
					return int64(1), nil
				}
				return int64(0), nil
			})
	})
}

// ipMatches implements fsw_ip_match semantics in Go (also used by tests).
func ipMatches(stored, pattern string) bool {
	stored = strings.TrimSpace(stored)
	pattern = strings.TrimSpace(pattern)
	if stored == "" || pattern == "" {
		return false
	}
	addr, err := netip.ParseAddr(stripZoneAndBrackets(stored))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if strings.Contains(pattern, "/") {
		pfx, err := netip.ParsePrefix(pattern)
		if err != nil {
			return false
		}
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits())
		if pfx.Addr().Is4() && pfx.Bits() > 32 {
			return false
		}
		return pfx.Masked().Contains(addr)
	}
	want, err := netip.ParseAddr(stripZoneAndBrackets(pattern))
	if err != nil {
		return false
	}
	return want.Unmap() == addr
}

func stripZoneAndBrackets(s string) string {
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	return s
}

// IsIPOrCIDR reports whether v is a complete IPv4/IPv6 address or CIDR prefix.
func IsIPOrCIDR(v string) bool {
	v = strings.TrimSpace(v)
	if strings.Contains(v, "/") {
		_, err := netip.ParsePrefix(v)
		return err == nil
	}
	_, err := netip.ParseAddr(stripZoneAndBrackets(v))
	return err == nil
}
