//go:build !linux && !windows && !darwin

package provider

func (scan *discovery) appendSystem(sources []Source) []Source {
	return sources
}
