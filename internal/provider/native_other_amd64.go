//go:build !windows && !darwin && !linux

package provider

func nativeCPU() string {
	return uncertainHost
}
