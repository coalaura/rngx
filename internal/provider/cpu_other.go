//go:build !amd64

package provider

func appendCPU(sources []Source) []Source {
	return sources
}
