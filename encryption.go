package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/dchest/bcrypt_pbkdf"
)

const (
	saltSize       = 16
	aesKeySize     = 32
	hmacBufferSize = sha256.BlockSize + sha256.Size
)

type keyEncryption struct {
	iterations int
	salt       [saltSize]byte
	iv         [aes.BlockSize]byte
	block      cipher.Block
}

// RFC 8018, Appendix A: EncryptedPrivateKeyInfo with PBES2 parameters.
type encryptedPrivateKey struct {
	Algorithm algorithmIdentifier[pbes2Parameters]
	Data      []byte
}

type algorithmIdentifier[Parameters any] struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters Parameters
}

type pbes2Parameters struct {
	Derivation algorithmIdentifier[pbkdf2Parameters]
	Encryption algorithmIdentifier[[]byte]
}

type pbkdf2Parameters struct {
	Salt       []byte
	Iterations int
	PRF        pkix.AlgorithmIdentifier
}

func (encryption *keyEncryption) randomSize(encoding string) int {
	if encryption.iterations == 0 {
		return 0
	}

	if encoding == "openssh" {
		return saltSize
	}

	return saltSize + aes.BlockSize
}

func (encryption *keyEncryption) prepare(ctx context.Context, draw drawBytes, encoding string) error {
	random := make([]byte, encryption.randomSize(encoding))

	err := drawMaterial(ctx, draw, random)
	if err != nil {
		return err
	}

	copy(encryption.salt[:], random)
	copy(encryption.iv[:], random[saltSize:])

	return withSecret(func() error {
		buffers, err := lockPasswords()
		if err != nil {
			return fmt.Errorf("cannot lock password memory: %w", err)
		}

		defer unlockPasswords(buffers)

		password, err := promptPassword(ctx, buffers)
		if err != nil {
			return err
		}

		return encryption.derive(ctx, encoding, password, buffers[passwordSpace:2*passwordSpace])
	})
}

func (encryption *keyEncryption) derive(ctx context.Context, encoding string, password, scratch []byte) error {
	var (
		key []byte
		err error
	)

	if encoding == "openssh" {
		key, err = bcrypt_pbkdf.Key(password, encryption.salt[:], encryption.iterations, aesKeySize+aes.BlockSize)
	} else {
		key, err = deriveAESKey(ctx, password, scratch, encryption.salt, encryption.iterations)
	}

	clear(password)

	if err != nil {
		return err
	}

	// bcrypt_pbkdf allocates whole digest blocks, including an unused tail.
	defer clear(key[:cap(key)])

	if encoding == "openssh" {
		copy(encryption.iv[:], key[aesKeySize:])
	}

	encryption.block, err = aes.NewCipher(key[:aesKeySize])

	return err
}

func (encryption *keyEncryption) encryptPKCS8(plaintext []byte) ([]byte, error) {
	padding := aes.BlockSize - len(plaintext)%aes.BlockSize
	data := make([]byte, len(plaintext)+padding)
	copy(data, plaintext)

	for index := len(plaintext); index < len(data); index++ {
		data[index] = byte(padding)
	}

	cipher.NewCBCEncrypter(encryption.block, encryption.iv[:]).CryptBlocks(data, data)

	var info encryptedPrivateKey

	info.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	info.Data = data

	params := &info.Algorithm.Parameters
	params.Derivation.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	params.Derivation.Parameters.Salt = encryption.salt[:]
	params.Derivation.Parameters.Iterations = encryption.iterations
	params.Derivation.Parameters.PRF.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	params.Derivation.Parameters.PRF.Parameters = asn1.NullRawValue
	params.Encryption.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	params.Encryption.Parameters = encryption.iv[:]

	return asn1.Marshal(info)
}

// RFC 8018 section 5.2, one PBKDF2 block for AES-256. crypto/pbkdf2
// takes a string and crypto/hmac copies the password into heap-backed
// pads. Keep both RFC 2104 pads in the locked confirmation buffer instead.
func deriveAESKey(ctx context.Context, password, scratch []byte, salt [saltSize]byte, iterations int) ([]byte, error) {
	if fips140.Enforced() && len(password) < 14 {
		return nil, errors.New("FIPS 140-only mode requires at least 14 password bytes")
	}

	inner := scratch[:hmacBufferSize]
	outer := scratch[hmacBufferSize : 2*hmacBufferSize]

	clear(scratch)
	defer clear(scratch)

	if len(password) > sha256.BlockSize {
		digest := sha256.Sum256(password)
		copy(inner, digest[:])
		clear(digest[:])
	} else {
		copy(inner, password)
	}

	clear(password)

	for index := range sha256.BlockSize {
		outer[index] = inner[index] ^ 0x5c
		inner[index] ^= 0x36
	}

	// U1 hashes salt || INT(1); subsequent rounds hash the preceding U.
	message := inner[sha256.BlockSize:]
	copy(message, salt[:])
	binary.BigEndian.PutUint32(message[saltSize:], 1)
	size := sha256.BlockSize + saltSize + 4

	key := make([]byte, aesKeySize)

	for round := range iterations {
		if round%1024 == 0 {
			err := ctx.Err()
			if err != nil {
				clear(key)

				return nil, err
			}
		}

		digest := sha256.Sum256(inner[:size])
		copy(outer[sha256.BlockSize:], digest[:])
		digest = sha256.Sum256(outer)
		copy(message, digest[:])
		clear(digest[:])

		subtle.XORBytes(key, key, message)

		size = len(inner)
	}

	return key, nil
}
