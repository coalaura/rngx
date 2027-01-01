package main

import (
	"context"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"encoding/asn1"
	"errors"
)

const mlSeedSize = 32

type signingKey struct {
	seed     []byte
	secret   []byte
	mlPublic []byte
	public   []byte
}

type compositeECKey struct {
	Version int
	Scalar  []byte
	Curve   asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
}

func (algorithm keyAlgorithm) marshalSigning(ctx context.Context, draw drawBytes, encoding string, encryption *keyEncryption) ([]byte, []byte, error) {
	material := make([]byte, algorithm.drawSize(encoding))
	defer clear(material)

	err := drawMaterial(ctx, draw, material)
	if err != nil {
		return nil, nil, err
	}

	key := signingKey{secret: material[:algorithm.size()]}

	if algorithm.composite != 0 {
		key.seed = key.secret[:mlSeedSize]
		key.secret = key.secret[mlSeedSize:]

		signing, err := mldsa.NewPrivateKey(algorithm.params, key.seed)
		if err != nil {
			return nil, nil, err
		}

		key.mlPublic = signing.PublicKey().Bytes()
	}

	if algorithm.curve == nil {
		edwards := ed25519.NewKeyFromSeed(key.secret)
		defer clear(edwards)

		key.public = edwards[ed25519.SeedSize:]

		// Standalone OpenSSH Ed25519 stores the seed followed by the public key.
		if algorithm.composite == 0 {
			key.secret = edwards
		}
	} else {
		// Resample only the scalar, retaining the independent ML-DSA seed.
		scalar, err := sampleScalar(ctx, draw, algorithm.curve, key.secret)
		if err != nil {
			return nil, nil, err
		}

		key.public, err = scalar.PublicKey.Bytes()
		if err != nil {
			return nil, nil, err
		}
	}

	if encoding == "openssh" {
		return key.marshalSSH(algorithm, material[algorithm.size():], encryption)
	}

	return key.marshalDER(algorithm)
}

func (key signingKey) marshalDER(algorithm keyAlgorithm) ([]byte, []byte, error) {
	oid := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, algorithm.composite}

	rawPublic := make([]byte, 0, len(key.mlPublic)+len(key.public))
	rawPublic = append(rawPublic, key.mlPublic...)
	rawPublic = append(rawPublic, key.public...)

	if algorithm.curve != nil {
		// RFC 10073 requires the RFC 5915 named curve but omits the public point.
		var err error

		key.secret, err = marshalCompositeEC(algorithm.curve, key.secret)
		if err != nil {
			return nil, nil, err
		}

		defer clear(key.secret)
	}

	rawPrivate := make([]byte, 0, len(key.seed)+len(key.secret))
	rawPrivate = append(rawPrivate, key.seed...)
	rawPrivate = append(rawPrivate, key.secret...)
	defer clear(rawPrivate)

	return marshalDERPair(oid, rawPrivate, rawPublic)
}

func marshalCompositeEC(curve elliptic.Curve, scalar []byte) ([]byte, error) {
	var oid asn1.ObjectIdentifier

	switch curve {
	case elliptic.P256():
		oid = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	case elliptic.P384():
		oid = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	case elliptic.P521():
		oid = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	default:
		return nil, errors.New("unsupported composite curve")
	}

	return asn1.Marshal(compositeECKey{Version: 1, Scalar: scalar, Curve: oid})
}
