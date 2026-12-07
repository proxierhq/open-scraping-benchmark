package ssrf

import (
	"fmt"
	"net"
	"net/netip"
)

// ipv6AllocatedGlobalUnicast restricts IPv6 strictly to the IANA-allocated
// global unicast space (2000::/3) rather than relying on Go's broader
// netip.Addr.IsGlobalUnicast.
var ipv6AllocatedGlobalUnicast = netip.MustParsePrefix("2000::/3")

// disallowedIPv4Prefixes contains all non-public and special-purpose IPv4
// ranges from the IANA IPv4 Special-Purpose Address Registry.
var disallowedIPv4Prefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",       // "This network" (RFC 1122)
	"10.0.0.0/8",      // RFC 1918 private
	"100.64.0.0/10",   // CGNAT / Shared Address Space (RFC 6598)
	"127.0.0.0/8",     // Loopback
	"169.254.0.0/16",  // Link-local / Cloud metadata (169.254.169.254)
	"172.16.0.0/12",   // RFC 1918 private
	"192.0.0.0/24",    // IETF Protocol Assignments (RFC 6890)
	"192.0.2.0/24",    // Documentation TEST-NET-1 (RFC 5737)
	"192.88.99.0/24",  // Deprecated 6to4 Relay Anycast (RFC 7526)
	"192.168.0.0/16",  // RFC 1918 private
	"198.18.0.0/15",   // Benchmarking (RFC 2544)
	"198.51.100.0/24", // Documentation TEST-NET-2 (RFC 5737)
	"203.0.113.0/24",  // Documentation TEST-NET-3 (RFC 5737)
	"224.0.0.0/4",     // Multicast
	"240.0.0.0/4",     // Reserved & limited broadcast (255.255.255.255)
})

// allowedIPv6Exceptions lists more-specific IANA IPv6 Special-Purpose Address
// Registry entries inside 2001::/23 that IANA explicitly marks Globally Reachable.
var allowedIPv6Exceptions = mustParsePrefixes([]string{
	"2001:1::1/128",   // Port Control Protocol Anycast (RFC 7723)
	"2001:1::2/128",   // Traversal Using Relays around NAT Anycast (RFC 8155)
	"2001:1::3/128",   // DNS-SD Anycast (RFC 8775)
	"2001:3::/32",     // AMT (RFC 7450)
	"2001:4:112::/48", // AS112-v6 (RFC 7535)
})

// disallowedIPv6Prefixes excludes IANA IPv6 Special-Purpose Address Registry
// non-public ranges inside 2000::/3 (plus explicit defense-in-depth exclusions
// outside 2000::/3).
var disallowedIPv6Prefixes = mustParsePrefixes([]string{
	// Special-purpose ranges inside 2000::/3:
	"2001::/23",     // IETF Protocol Assignments (RFC 2928)
	"2001::/32",     // Teredo tunneling (RFC 4380)
	"2001:2::/48",   // BMWG Benchmarking (RFC 5180)
	"2001:10::/28",  // Deprecated ORCHID (RFC 4843)
	"2001:20::/28",  // ORCHIDv2 (RFC 7343)
	"2001:30::/28",  // Drone Remote ID Protocol Entity Tags (RFC 9374)
	"2001:db8::/32", // Documentation (RFC 3849)
	"2002::/16",     // 6to4 tunneling (RFC 3056)
	"3fff::/20",     // Documentation (RFC 9637)

	// Defense-in-depth exclusions outside 2000::/3:
	"::/96",           // Unspecified, loopback, and deprecated IPv4-compatible IPv6
	"::ffff:0:0/96",   // IPv4-mapped IPv6 (unmapped prior to check)
	"::ffff:0:0:0/96", // IPv4-translated IPv6 (RFC 2765)
	"64:ff9b::/96",    // NAT64 Well-Known Prefix (RFC 6052)
	"64:ff9b:1::/48",  // NAT64 Local-Use Prefix (RFC 8215)
	"100::/64",        // Discard-Only (RFC 6666)
	"5f00::/16",       // Segment Routing SRv6 SIDs (RFC 9602)
	"fc00::/7",        // Unique Local Address (RFC 4193)
	"fe80::/10",       // Link-local unicast
	"fec0::/10",       // Deprecated site-local
	"ff00::/8",        // Multicast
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
		return fmt.Errorf("%w: zoned IP address is not allowed", ErrDisallowedIP)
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
// IPv6 addresses are strictly restricted to IANA-allocated global unicast
// 2000::/3 minus special-purpose prefixes.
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

	if addr.Is4() {
		for _, prefix := range disallowedIPv4Prefixes {
			if prefix.Contains(addr) {
				return false
			}
		}
		return true
	}

	if !ipv6AllocatedGlobalUnicast.Contains(addr) {
		return false
	}
	for _, prefix := range allowedIPv6Exceptions {
		if prefix.Contains(addr) {
			return true
		}
	}
	for _, prefix := range disallowedIPv6Prefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
