//go:build !linux

package provider

func (scan *discovery) appendDevices(sources []Source) []Source {
	return sources
}

func topology() cacheSizes {
	return defaultSizes()
}
