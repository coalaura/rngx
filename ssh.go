package main

import (
	"bytes"
	"encoding/binary"
	"errors"
)

const (
	sshMagic     = "openssh-key-v1\x00"
	sshCheckSize = 4
	sshBlockSize = 8
)

func (key compositeKey) marshalSSH(algorithm keyAlgorithm, check []byte) ([]byte, []byte, error) {
	if algorithm.sshName == "" {
		return nil, nil, errors.New("unsupported SSH key algorithm")
	}

	// draft-ietf-sshm-composite-sigs: Ed25519 uses fixed-width fields.
	// P-384 embeds a string for the point and a positive mpint for the scalar.
	if algorithm.curve != nil {
		key.public = appendSSHString(nil, key.public)
		key.secret = sshScalar(key.secret)
		defer clear(key.secret)
	}

	publicSize := len(key.mlPublic) + len(key.public)

	public := make([]byte, 0, 4+len(algorithm.sshName)+4+publicSize)
	public = appendSSHString(public, []byte(algorithm.sshName))
	public = binary.BigEndian.AppendUint32(public, uint32(publicSize))
	public = append(public, key.mlPublic...)
	public = append(public, key.public...)

	// OpenSSH PROTOCOL.key: one unencrypted key, with an empty comment.
	secretSize := len(key.seed) + len(key.secret)
	blockSize := 2*sshCheckSize + len(public) + 4 + secretSize + 4
	padding := (sshBlockSize - blockSize%sshBlockSize) % sshBlockSize
	headerSize := len(sshMagic) + 2*(4+len("none")) + 4 + 4

	private := make([]byte, 0, headerSize+4+len(public)+4+blockSize+padding)
	private = append(private, sshMagic...)
	private = appendSSHString(private, []byte("none"))
	private = appendSSHString(private, []byte("none"))
	private = appendSSHString(private, nil)
	private = binary.BigEndian.AppendUint32(private, 1)
	private = appendSSHString(private, public)
	private = binary.BigEndian.AppendUint32(private, uint32(blockSize+padding))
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
