//go:build !amd64 && !(linux && arm64)

package provider

func counter() (string, func() uint64) {
	return portableCounter()
}

func appendCPU(sources []Source) []Source {
	return sources
}
