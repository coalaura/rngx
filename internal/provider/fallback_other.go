//go:build !amd64

package provider

func fallbackCPU() []Source {
	return appendCPU(nil)
}
