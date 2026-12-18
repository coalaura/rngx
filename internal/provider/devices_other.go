//go:build !linux

package provider

func appendDevices(sources []Source) []Source {
	return sources
}

func topology() cacheSizes {
	return defaultSizes()
}
