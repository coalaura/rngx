package main

import (
	"context"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
)

const mlSeedSize = 32

type compositeKey struct {
	seed     []byte
	secret   []byte
	mlPublic []byte
	public   []byte
}

type compositePrivateKey struct {
	Version   int
	Algorithm pkix.AlgorithmIdentifier
	Private   []byte
}

type compositePublicKey struct {
	Algorithm pkix.AlgorithmIdentifier
	Public    asn1.BitString
}

type compositeECKey struct {
	Version int
	Scalar  []byte
	Curve   asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
}

// RFC 10073 assigns these algorithm identifiers under id-alg (1.3.6.1.5.5.7.6).
var composites = [...]keyAlgorithm{
	{name: "ml-dsa-44-ed25519", params: mldsa.MLDSA44(), composite: 39, sshName: "ssh-mldsa44-ed25519"},
	{name: "ml-dsa-44-ecdsa-p256", params: mldsa.MLDSA44(), composite: 40, curve: elliptic.P256()},
	{name: "ml-dsa-65-ecdsa-p256", params: mldsa.MLDSA65(), composite: 45, curve: elliptic.P256()},
	{name: "ml-dsa-65-ecdsa-p384", params: mldsa.MLDSA65(), composite: 46, curve: elliptic.P384()},
	{name: "ml-dsa-65-ed25519", params: mldsa.MLDSA65(), composite: 48},
	{name: "ml-dsa-87-ecdsa-p384", params: mldsa.MLDSA87(), composite: 49, curve: elliptic.P384(), sshName: "ssh-mldsa87-p384"},
	{name: "ml-dsa-87-ecdsa-p521", params: mldsa.MLDSA87(), composite: 54, curve: elliptic.P521()},
}

func (algorithm keyAlgorithm) drawSize(encoding string) int {
	if encoding == "ssh" {
		return algorithm.size() + sshCheckSize
	}

	return algorithm.size()
}

func (algorithm keyAlgorithm) marshalComposite(ctx context.Context, draw drawBytes, encoding string, encryption *keyEncryption) ([]byte, []byte, error) {
	material := make([]byte, algorithm.drawSize(encoding))
	defer clear(material)

	err := drawMaterial(ctx, draw, material)
	if err != nil {
		return nil, nil, err
	}

	key := compositeKey{
		seed:   material[:mlSeedSize],
		secret: material[mlSeedSize:algorithm.size()],
	}

	signing, err := mldsa.NewPrivateKey(algorithm.params, key.seed)
	if err != nil {
		return nil, nil, err
	}

	key.mlPublic = signing.PublicKey().Bytes()

	if algorithm.curve == nil {
		edwards := ed25519.NewKeyFromSeed(key.secret)
		defer clear(edwards)

		key.public = edwards[ed25519.SeedSize:]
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

	if encoding == "ssh" {
		return key.marshalSSH(algorithm, material[algorithm.size():], encryption)
	}

	return key.marshalDER(algorithm)
}

func (key compositeKey) marshalDER(algorithm keyAlgorithm) ([]byte, []byte, error) {
	identifier := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, algorithm.composite}}

	rawPublic := make([]byte, 0, len(key.mlPublic)+len(key.public))
	rawPublic = append(rawPublic, key.mlPublic...)
	rawPublic = append(rawPublic, key.public...)

	bits := asn1.BitString{Bytes: rawPublic, BitLength: len(rawPublic) * 8}

	public, err := asn1.Marshal(compositePublicKey{Algorithm: identifier, Public: bits})
	if err != nil {
		return nil, nil, err
	}

	if algorithm.curve != nil {
		// RFC 10073 requires the RFC 5915 named curve but omits the public point.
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

	private, err := asn1.Marshal(compositePrivateKey{Algorithm: identifier, Private: rawPrivate})

	return private, public, err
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
