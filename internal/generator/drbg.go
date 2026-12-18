package generator

import (
	"crypto/hmac"
	"crypto/sha256"
	"hash"
)

// HMAC_DRBG with SHA-256, SP 800-90A Rev. 1 section 10.1.2. The caller
// limits requests to 2^19 bits and reseeds between groups of requests.
type drbg struct {
	key   [sha256.Size]byte
	value [sha256.Size]byte
}

func (state *drbg) instantiate(seed []byte) {
	clear(state.key[:])

	for index := range state.value {
		state.value[index] = 1
	}

	state.update(seed)
}

func (state *drbg) update(seed []byte) {
	state.round(0, seed)

	if len(seed) > 0 {
		state.round(1, seed)
	}
}

func (state *drbg) round(separator byte, seed []byte) {
	mac := hmac.New(sha256.New, state.key[:])
	mac.Write(state.value[:])
	mac.Write([]byte{separator})
	mac.Write(seed)

	copy(state.key[:], mac.Sum(state.key[:0]))

	state.next(hmac.New(sha256.New, state.key[:]))
}

func (state *drbg) next(mac hash.Hash) {
	mac.Reset()
	mac.Write(state.value[:])

	copy(state.value[:], mac.Sum(state.value[:0]))
}

func (state *drbg) generate(output []byte) {
	mac := hmac.New(sha256.New, state.key[:])

	for len(output) > 0 {
		state.next(mac)

		written := copy(output, state.value[:])
		output = output[written:]
	}

	state.update(nil)
}
