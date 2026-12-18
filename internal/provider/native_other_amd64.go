//go:build !windows && !darwin

package provider

func nativeCPU() string {
	return ""
}
