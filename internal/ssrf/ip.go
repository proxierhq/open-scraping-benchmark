package ssrf

import (
	"fmt"
	"net"
	"net/netip"
)

// disallowedPrefixes contains all non-public and special-purpose IPv4/IPv6
// ranges that must never be targeted by outbound benchmark or Live Test traffic.
var disallowedPrefixes = mustParsePrefixes([]string{
	// IPv4 special-purpose & non-public ranges
	"0.0.0.0/8",          // "This network" (RFC 1122)
	"10.0.0.0/8",         // RFC 1918 private
	"100.64.0.0/10",      // CGNAT / Shared Address Space (RFC 6598)
	"127.0.0.0/8",        // Loopback
	"169.254.0.0/16",     // Link-local / Cloud metadata (169.254.169.254)
	"172.16.0.0/12",      // RFC 1918 private
	"192.0.0.0/24",       // IETF Protocol Assignments (RFC 6890)
	"192.0.2.0/24",       // Documentation TEST-NET-1 (RFC 5737)
	"192.88.99.0/24",     // Deprecated 6to4 Relay Anycast (RFC 7526)
	"192.168.0.0/16",     // RFC 1918 private
	"198.18.0.0/15",      // Benchmarking (RFC 2544)
	"198.51.100.0/24",    // Documentation TEST-NET-2 (RFC 5737)
	"203.0.113.0/24",     // Documentation TEST-NET-3 (RFC 5737)
	"224.0.0.0/4",        // Multicast
	"240.0.0.0/4",        // Reserved & limited broadcast (255.255.255.255)

	// IPv6 special-purpose & non-public ranges
	"::/96",              // Unspecified, loopback, and deprecated IPv4-compatible IPv6
	"::ffff:0:0/96",      // IPv4-mapped IPv6 (unmapped prior to check; defense-in-depth)
	"::ffff:0:0:0/96",    // IPv4-translated IPv6 (RFC 2765)
	"64:ff9b::/96",       // NAT64 Well-Known Prefix (RFC 6052)
	"64:ff9b:1::/48",     // NAT64 Local-Use Prefix (RFC 8215)
	"100::/64",           // Discard-Only (RFC 6666)
	"2001::/32",          // Teredo tunneling (can embed private IPv4)
	"2001:2::/48",        // Benchmarking (RFC 5180)
	"2001:10::/28",       // Deprecated ORCHID
	"2001:20::/28",       // ORCHIDv2
	"2001:db8::/32",      // Documentation (RFC 3849)
	"2002::/16",          // 6to4 tunneling (can embed private IPv4)
	"3fff::/20",          // Documentation (RFC 9637)
	"fc00::/7",           // Unique Local Address (RFC 4193)
	"fe80::/10",          // Link-local unicast
	"fec0::/10",          // Deprecated site-local
	"ff00::/8",           // Multicast
})

func mustParsePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, cidr := range cidrs {
		out = append(out, netip.MustParsePrefix(cidr))
	}
	return out
}

// ValidateAddr ensures addr is a globally routable public unicast IP address.
// IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1) are unwrapped before
// policy checks so they cannot bypass IPv4 restrictions.
func ValidateAddr(addr netip.Addr) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrDisallowedIP)
	}
	if addr.Zone() != "" {
		return fmt.Errorf("%w: zoned IP address %q is not allowed", ErrDisallowedIP, addr.String())
	}

	unmapped := addr.Unmap()
	if !IsPublicUnicastAddr(unmapped) {
		return fmt.Errorf("%w: address %s is not a globally routable public unicast IP", ErrDisallowedIP, unmapped.String())
	}
	return nil
}

// ValidateIP converts a net.IP to netip.Addr and validates it via ValidateAddr.
func ValidateIP(ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("%w: invalid IP address", ErrDisallowedIP)
	}
	return ValidateAddr(addr)
}

// IsPublicUnicastAddr reports whether addr (after unmapping IPv4-mapped IPv6)
// is a globally routable public unicast IP address outside all reserved ranges.
func IsPublicUnicastAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}

	addr = addr.Unmap()

	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		!addr.IsGlobalUnicast() {
		return false
	}

	for _, prefix := range disallowedPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}

	return true
}
