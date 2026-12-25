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
	"encoding/pem"
	"fmt"
	"io"
)

type keyAlgorithm struct {
	name   string
	curve  elliptic.Curve
	params mldsa.Parameters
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
	if algorithm.curve != nil {
		return (algorithm.curve.Params().N.BitLen() + 7) / 8
	}

	return 32
}

func (algorithm keyAlgorithm) generate(ctx context.Context, draw drawBytes) (privateKey, error) {
	size := algorithm.size()

	material := make([]byte, size)
	defer clear(material)

	buffer := bytes.NewBuffer(material[:0])

	// GenerateKey can ignore its randomness argument. Import only the bytes
	// drawn from this request, including every rejection-sampling retry.
	for {
		err := ctx.Err()
		if err != nil {
			return nil, err
		}

		buffer.Reset()

		err = draw(ctx, buffer, int64(size))
		if err != nil {
			return nil, err
		}

		if buffer.Len() != size {
			return nil, io.ErrUnexpectedEOF
		}

		switch algorithm.name {
		case "ed25519":
			return ed25519.NewKeyFromSeed(material), nil
		case "x25519":
			return ecdh.X25519().NewPrivateKey(material)
		case "ml-dsa-44", "ml-dsa-65", "ml-dsa-87":
			return mldsa.NewPrivateKey(algorithm.params, material)
		}

		// P-521 uses only one bit of the first octet. Reject zero and
		// out-of-range candidates instead of reducing modulo the order.
		material[0] &= 0xff >> (size*8 - algorithm.curve.Params().N.BitLen())

		key, err := ecdsa.ParseRawPrivateKey(algorithm.curve, material)
		if err == nil {
			return key, nil
		}

		clear(material)
	}
}

func (algorithm keyAlgorithm) write(ctx context.Context, draw drawBytes, prefix, encoding string, summary *diagnostics) (err error) {
	var out outputs

	defer out.finish(&err)

	private, err := out.create(prefix + "." + encoding)
	if err != nil {
		return err
	}

	public, err := out.create(prefix + ".pub." + encoding)
	if err != nil {
		return err
	}

	key, err := algorithm.generate(ctx, draw)
	if err != nil {
		return err
	}

	if signing, ok := key.(ed25519.PrivateKey); ok {
		defer clear(signing)
	}

	secret, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}

	defer clear(secret)

	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}

	err = ctx.Err()
	if err != nil {
		return err
	}

	err = writeKey(public, encoding, "PUBLIC KEY", spki)
	if err != nil {
		return err
	}

	err = writeKey(private, encoding, "PRIVATE KEY", secret)
	if err != nil {
		return err
	}

	summary.fingerprint = sha256.Sum256(spki)

	return ctx.Err()
}

func findAlgorithm(name string) (keyAlgorithm, error) {
	for _, algorithm := range algorithms {
		if name == algorithm.name {
			return algorithm, nil
		}
	}

	return keyAlgorithm{}, fmt.Errorf("unsupported key algorithm %q (see rngx key --help)", name)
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
