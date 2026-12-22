package provider

import "fmt"

// boundedAttr returns an attribute value that must lie in [0, max], or an error
// naming the attribute. A value outside the field's width is refused, not wrapped.
func boundedAttr(name string, value, max int64) (int64, error) {
	if value < 0 || value > max {
		return 0, fmt.Errorf("%s must be between 0 and %d, got %d", name, max, value)
	}
	return value, nil
}
