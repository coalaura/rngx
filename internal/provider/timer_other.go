//go:build !windows

package provider

import "time"

const timerName = "monotonic ns"

func measurementNow() time.Time {
	return time.Now()
}
