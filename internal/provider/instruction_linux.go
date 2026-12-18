package provider

const (
	atHwcap2  = 26
	hwcap2RNG = 1 << 16
)

func appendARM(sources []Source, vector [][2]uintptr, random, reseed func() (uint64, bool)) []Source {
	for _, entry := range vector {
		if entry[0] == atHwcap2 && entry[1]&hwcap2RNG != 0 {
			return append(sources,
				Source{Name: "rndr", Group: "cpu-rng", Kind: Supplemental, Exclusion: "possibly emulated DRBG", Read: instruction(true, random)},
				Source{Name: "rndrrs", Group: "cpu-rng", Kind: Supplemental, Exclusion: "possibly emulated reseeded DRBG", Read: instruction(true, reseed)},
			)
		}
	}

	return sources
}
