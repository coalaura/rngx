package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"strings"
)

const (
	sshMagic     = "openssh-key-v1\x00"
	sshCheckSize = 4
	sshBlockSize = 8
)

func (key signingKey) marshalSSH(algorithm keyAlgorithm, check []byte, encryption *keyEncryption) ([]byte, []byte, error) {
	if algorithm.sshName == "" {
		return nil, nil, errors.New("unsupported SSH key algorithm")
	}

	var curve string

	if algorithm.curve != nil {
		key.secret = sshScalar(key.secret)
		defer clear(key.secret)

		if algorithm.composite == 0 {
			curve = strings.TrimPrefix(algorithm.sshName, "ecdsa-sha2-")
			// The outer SSH string already supplies the mpint length.
			key.secret = key.secret[4:]
		} else {
			// The hybrid embeds both a point string and a scalar mpint.
			key.public = appendSSHString(nil, key.public)
		}
	}

	publicSize := len(key.mlPublic) + len(key.public)
	blobSize := 4 + len(algorithm.sshName) + 4 + publicSize

	if curve != "" {
		blobSize += 4 + len(curve)
	}

	public := make([]byte, 0, blobSize)
	public = appendSSHString(public, []byte(algorithm.sshName))

	if curve != "" {
		public = appendSSHString(public, []byte(curve))
	}

	public = binary.BigEndian.AppendUint32(public, uint32(publicSize))
	public = append(public, key.mlPublic...)
	public = append(public, key.public...)

	// OpenSSH PROTOCOL.key: one key with an empty comment. Only the
	// private block, including its check integers and padding, is encrypted.
	cipherName := "none"
	kdfName := "none"
	alignment := sshBlockSize

	var options []byte

	if encryption.iterations != 0 {
		cipherName = "aes256-ctr"
		kdfName = "bcrypt"
		alignment = aes.BlockSize

		options = make([]byte, 0, 4+saltSize+4)
		options = appendSSHString(options, encryption.salt[:])
		options = binary.BigEndian.AppendUint32(options, uint32(encryption.iterations))
	}

	secretSize := len(key.seed) + len(key.secret)
	blockSize := 2*sshCheckSize + len(public) + 4 + secretSize + 4
	padding := (alignment - blockSize%alignment) % alignment
	headerSize := len(sshMagic) + 4 + len(cipherName) + 4 + len(kdfName) + 4 + len(options) + 4

	private := make([]byte, 0, headerSize+4+len(public)+4+blockSize+padding)
	private = append(private, sshMagic...)
	private = appendSSHString(private, []byte(cipherName))
	private = appendSSHString(private, []byte(kdfName))
	private = appendSSHString(private, options)
	private = binary.BigEndian.AppendUint32(private, 1)
	private = appendSSHString(private, public)
	private = binary.BigEndian.AppendUint32(private, uint32(blockSize+padding))
	start := len(private)

	private = append(private, check...)
	private = append(private, check...)
	private = append(private, public...)
	private = binary.BigEndian.AppendUint32(private, uint32(secretSize))
	private = append(private, key.seed...)
	private = append(private, key.secret...)
	private = appendSSHString(private, nil)

	for index := 1; index <= padding; index++ {
		private = append(private, byte(index))
	}

	if encryption.iterations != 0 {
		block := private[start:]
		cipher.NewCTR(encryption.block, encryption.iv[:]).XORKeyStream(block, block)
	}

	return private, public, nil
}

func appendSSHString(buffer, data []byte) []byte {
	buffer = binary.BigEndian.AppendUint32(buffer, uint32(len(data)))

	return append(buffer, data...)
}

func sshScalar(scalar []byte) []byte {
	scalar = bytes.TrimLeft(scalar, "\x00")
	padding := int(scalar[0] >> 7)
	length := len(scalar) + padding

	encoded := make([]byte, 4+length)
	binary.BigEndian.PutUint32(encoded, uint32(length))
	copy(encoded[4+padding:], scalar)

	return encoded
}
