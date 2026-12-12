package registry

import (
	"fmt"
	"strconv"
	"time"
)

// Never echo an arbitrary upstream header. Retry hints are bounded numeric
// evidence, not instructions to retry immediately or evade a registry quota.
func rateLimitError(header string) error {
	if n, err := strconv.ParseUint(header, 10, 32); err == nil {
		return fmt.Errorf("registry rate limited; retry after %d seconds", n)
	}
	if when, err := time.Parse(time.RFC1123, header); err == nil {
		n := int64(time.Until(when).Seconds())
		if n < 0 {
			n = 0
		}
		return fmt.Errorf("registry rate limited; retry after %d seconds", n)
	}
	return fmt.Errorf("registry rate limited")
}
