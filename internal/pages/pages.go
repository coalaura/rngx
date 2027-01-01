// Package pages allocates private memory directly from the operating system.
package pages

type Region []byte

func (region Region) Touch(page int) {
	for offset := 0; offset < len(region); offset += page {
		region[offset] = 1
	}
}
