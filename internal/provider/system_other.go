//go:build !linux && !windows && !darwin

package provider

func appendSystem(sources []Source) []Source {
	return sources
}
