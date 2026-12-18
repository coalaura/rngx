//go:build !linux

package provider

import "time"

func appendDevices(sources []Source) []Source {
	return sources
}

func topology() cacheSizes {
	return defaultSizes()
}

func referenceClock() (int64, error) {
	return time.Now().UnixNano(), nil
}
