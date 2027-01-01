package main

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/asn1"
	"errors"

	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// NIST kems (2.16.840.1.101.3.4.4) algorithm identifiers.
const (
	kem512  = 1
	kem768  = 2
	kem1024 = 3
)

func (algorithm keyAlgorithm) marshalPQ(ctx context.Context, draw drawBytes) ([]byte, []byte, error) {
	material := make([]byte, algorithm.size())
	defer clear(material)

	err := drawMaterial(ctx, draw, material)
	if err != nil {
		return nil, nil, err
	}

	if algorithm.slh != 0 {
		_, signing, err := slhdsa.GenerateKey(bytes.NewReader(material), algorithm.slh)
		if err != nil {
			return nil, nil, err
		}

		private, err := signing.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}

		defer clear(private)

		// FIPS 205 encodes the public key (PK.seed || PK.root) as the last half.
		oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, algorithm.slhOID}

		return marshalDERPair(oid, private, private[len(private)/2:])
	}

	public, err := algorithm.encapsulationKey(material)
	if err != nil {
		return nil, nil, err
	}

	// ML-KEM seed-only PKCS#8 uses an implicitly tagged [0] OCTET STRING.
	seed := [2 + mlkem.SeedSize]byte{0x80, mlkem.SeedSize}
	copy(seed[2:], material)
	defer clear(seed[:])

	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, algorithm.kem}

	return marshalDERPair(oid, seed[:], public)
}

func (algorithm keyAlgorithm) encapsulationKey(seed []byte) ([]byte, error) {
	switch algorithm.kem {
	case kem512:
		public, _ := mlkem512.NewKeyFromSeed(seed)

		return public.MarshalBinary()
	case kem768:
		key, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, err
		}

		return key.EncapsulationKey().Bytes(), nil
	case kem1024:
		key, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, err
		}

		return key.EncapsulationKey().Bytes(), nil
	default:
		return nil, errors.New("unsupported ML-KEM parameter set")
	}
}
