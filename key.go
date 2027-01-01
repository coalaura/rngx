package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
)

type keyAlgorithm struct {
	name      string
	curve     elliptic.Curve
	params    mldsa.Parameters
	composite int
	sshName   string
}

type privateKey interface {
	Public() crypto.PublicKey
}

type drawBytes func(context.Context, io.Writer, int64) error

var algorithms = [...]keyAlgorithm{
	{name: "ed25519"},
	{name: "x25519"},
	{name: "ecdsa-p256", curve: elliptic.P256()},
	{name: "ecdsa-p384", curve: elliptic.P384()},
	{name: "ecdsa-p521", curve: elliptic.P521()},
	{name: "ml-dsa-44", params: mldsa.MLDSA44()},
	{name: "ml-dsa-65", params: mldsa.MLDSA65()},
	{name: "ml-dsa-87", params: mldsa.MLDSA87()},
}

func (algorithm keyAlgorithm) size() int {
	size := 32

	if algorithm.curve != nil {
		size = (algorithm.curve.Params().N.BitLen() + 7) / 8
	}

	if algorithm.composite != 0 {
		size += mlSeedSize
	}

	return size
}

func (algorithm keyAlgorithm) generate(ctx context.Context, draw drawBytes) (privateKey, error) {
	material := make([]byte, algorithm.size())
	defer clear(material)

	err := drawMaterial(ctx, draw, material)
	if err != nil {
		return nil, err
	}

	switch algorithm.name {
	case "ed25519":
		return ed25519.NewKeyFromSeed(material), nil
	case "x25519":
		return ecdh.X25519().NewPrivateKey(material)
	case "ml-dsa-44", "ml-dsa-65", "ml-dsa-87":
		return mldsa.NewPrivateKey(algorithm.params, material)
	}

	return sampleScalar(ctx, draw, algorithm.curve, material)
}

func (algorithm keyAlgorithm) marshalPair(ctx context.Context, draw drawBytes, encoding string, encryption *keyEncryption) ([]byte, []byte, error) {
	if algorithm.composite != 0 {
		return algorithm.marshalComposite(ctx, draw, encoding, encryption)
	}

	key, err := algorithm.generate(ctx, draw)
	if err != nil {
		return nil, nil, err
	}

	if signing, ok := key.(ed25519.PrivateKey); ok {
		defer clear(signing)
	}

	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, nil, err
	}

	secret, err := x509.MarshalPKCS8PrivateKey(key)

	return secret, public, err
}

func (algorithm keyAlgorithm) write(ctx context.Context, draw drawBytes, prefix, encoding string, encryption *keyEncryption, summary *diagnostics) (err error) {
	var out outputs

	defer out.finish(&err)

	privatePath := prefix + "." + encoding
	publicPath := prefix + ".pub." + encoding

	if encoding == "ssh" {
		privatePath = prefix
		publicPath = prefix + ".pub"
	}

	private, err := out.create(privatePath)
	if err != nil {
		return err
	}

	public, err := out.create(publicPath)
	if err != nil {
		return err
	}

	if encryption.iterations != 0 {
		defer clear(encryption.iv[:])

		err = encryption.prepare(ctx, draw, encoding)
		if err != nil {
			return err
		}
	}

	secret, blob, err := algorithm.marshalPair(ctx, draw, encoding, encryption)
	if err != nil {
		return err
	}

	defer clear(secret)

	err = ctx.Err()
	if err != nil {
		return err
	}

	label := "PRIVATE KEY"

	if encoding == "ssh" {
		_, err = fmt.Fprintln(public, algorithm.sshName, base64.StdEncoding.EncodeToString(blob))
		label = "OPENSSH PRIVATE KEY"
		encoding = "pem"
	} else {
		if encryption.iterations != 0 {
			secret, err = encryption.encryptPKCS8(secret)
			if err != nil {
				return err
			}

			label = "ENCRYPTED PRIVATE KEY"
		}

		err = writeKey(public, encoding, "PUBLIC KEY", blob)
	}

	if err != nil {
		return err
	}

	err = writeKey(private, encoding, label, secret)
	if err != nil {
		return err
	}

	summary.fingerprint = sha256.Sum256(blob)

	return ctx.Err()
}

func findAlgorithm(name string) (keyAlgorithm, error) {
	for _, algorithm := range algorithms {
		if name == algorithm.name {
			return algorithm, nil
		}
	}

	for _, algorithm := range composites {
		if name == algorithm.name || name != "" && name == algorithm.sshName {
			return algorithm, nil
		}
	}

	return keyAlgorithm{}, fmt.Errorf("unsupported key algorithm %q (see rngx key --help)", name)
}

// GenerateKey can ignore its randomness argument. Import only the bytes
// drawn from this request, including every rejection-sampling retry.
func drawMaterial(ctx context.Context, draw drawBytes, material []byte) error {
	err := ctx.Err()
	if err != nil {
		return err
	}

	buffer := bytes.NewBuffer(material[:0:len(material)])

	err = draw(ctx, buffer, int64(len(material)))
	if err != nil {
		return err
	}

	if buffer.Len() != len(material) {
		return io.ErrUnexpectedEOF
	}

	return nil
}

func sampleScalar(ctx context.Context, draw drawBytes, curve elliptic.Curve, material []byte) (*ecdsa.PrivateKey, error) {
	for {
		// P-521 uses only one bit of the first octet. Reject zero and
		// out-of-range candidates instead of reducing modulo the order.
		material[0] &= 0xff >> (len(material)*8 - curve.Params().N.BitLen())

		key, err := ecdsa.ParseRawPrivateKey(curve, material)
		if err == nil {
			return key, nil
		}

		clear(material)

		err = drawMaterial(ctx, draw, material)
		if err != nil {
			return nil, err
		}
	}
}

func writeKey(output io.Writer, encoding, label string, data []byte) error {
	if encoding == "pem" {
		return pem.Encode(output, &pem.Block{Type: label, Bytes: data})
	}

	written, err := output.Write(data)
	if err == nil && written != len(data) {
		return io.ErrShortWrite
	}

	return err
}
