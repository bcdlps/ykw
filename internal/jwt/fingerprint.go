package jwt

import (
	"bcdlps/ykw/pkg/hashutil"
	"fmt"
	"net"
)

func buildFingerprint(ip, userAgent, secret string) string {
	maskedIP := maskIPv4(ip)
	raw := maskedIP + "|" + userAgent

	if secret != "" {
		if hexStr, err := hashutil.MAC256Hex([]byte(raw), []byte(secret)); err == nil && len(hexStr) >= 16 {
			return hexStr[:16]
		}
	}

	sum := hashutil.Sum256Hex([]byte(raw))
	if len(sum) >= 16 {
		return sum[:16]
	}
	return sum
}

func validateFingerprint(actual, expected string, enforce bool) error {
	if enforce {
		if actual == "" || actual != expected {
			return fmt.Errorf("%w: expected %s, got %s", ErrFingerprintMismatch, expected, actual)
		}
		return nil
	}
	if actual != "" && actual != expected {
		return fmt.Errorf("%w: expected %s, got %s", ErrFingerprintMismatch, expected, actual)
	}
	return nil
}

func maskIPv4(ip string) string {
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}

	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if v4 := parsed.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.0", v4[0], v4[1], v4[2])
	}
	return parsed.String()
}
