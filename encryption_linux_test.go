package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

const testPassword = "test passphrase"

func TestEncryptedPKCS8(t *testing.T) {
	encodings := []string{"pem", "der"}

	for _, encoding := range encodings {
		prefix := filepath.Join(t.TempDir(), "pair")
		args := []string{"ed25519", "-e", encoding, "--iterations", "17"}

		err := encryptedPair(t, prefix, args, testPassword+"x\177\r", testPassword+"\r")
		if err != nil {
			t.Fatal(err)
		}

		private := readKey(t, prefix+"."+encoding, "ENCRYPTED PRIVATE KEY", encoding)
		public := readKey(t, prefix+".pub."+encoding, "PUBLIC KEY", encoding)
		checkPermissions(t, prefix+"."+encoding)

		var info encryptedPrivateKey

		rest, err := asn1.Unmarshal(private, &info)
		if err != nil || len(rest) != 0 {
			t.Fatalf("invalid encrypted key: %v", err)
		}

		params := info.Algorithm.Parameters

		kdf := params.Derivation.Parameters
		if kdf.Iterations != 17 || len(kdf.Salt) != saltSize {
			t.Fatal("unexpected PBKDF2 parameters")
		}

		key, err := pbkdf2.Key(sha256.New, testPassword, kdf.Salt, kdf.Iterations, aesKeySize)
		if err != nil {
			t.Fatal(err)
		}

		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}

		data := info.Data
		cipher.NewCBCDecrypter(block, params.Encryption.Parameters).CryptBlocks(data, data)

		padding := int(data[len(data)-1])
		if padding < 1 || padding > aes.BlockSize || !bytes.HasSuffix(data, bytes.Repeat([]byte{byte(padding)}, padding)) {
			t.Fatal("invalid PKCS#7 padding")
		}

		parsed, err := x509.ParsePKCS8PrivateKey(data[:len(data)-padding])
		if err != nil {
			t.Fatal(err)
		}

		derived, err := x509.MarshalPKIXPublicKey(parsed.(ed25519.PrivateKey).Public())
		if err != nil || !bytes.Equal(derived, public) {
			t.Fatalf("public key mismatch: %v", err)
		}
	}
}

func TestEncryptedSSH(t *testing.T) {
	names := []string{"ed25519", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "ml-dsa-44-ed25519"}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			checkEncryptedSSH(t, name)
		})
	}
}

func checkEncryptedSSH(t *testing.T, name string) {
	t.Helper()

	prefix := filepath.Join(t.TempDir(), "pair")
	args := []string{name, "-e", "openssh", "--iterations", "2"}

	err := encryptedPair(t, prefix, args, testPassword+"\r", testPassword+"\r")
	if err != nil {
		t.Fatal(err)
	}

	private, err := os.ReadFile(prefix)
	if err != nil {
		t.Fatal(err)
	}

	_, err = ssh.ParsePrivateKeyWithPassphrase(private, []byte("wrong"))
	if err == nil {
		t.Fatal("accepted incorrect password")
	}

	signer, err := ssh.ParsePrivateKeyWithPassphrase(private, []byte(testPassword))
	if err != nil {
		t.Fatal(err)
	}

	public, err := os.ReadFile(prefix + ".pub")
	if err != nil || !bytes.Equal(ssh.MarshalAuthorizedKey(signer.PublicKey()), public) {
		t.Fatalf("SSH public key mismatch: %v", err)
	}
}

func TestPasswordErrors(t *testing.T) {
	cases := [][]string{
		{"do not match", "first\r", "second\r"},
		{"empty", "\r"},
		{"exceeds", strings.Repeat("x", maxPassword+1) + "\r"},
		{"canceled", "interrupt\003"},
	}

	for _, inputs := range cases {
		directory := t.TempDir()
		prefix := filepath.Join(directory, "pair")

		err := encryptedPair(t, prefix, []string{"ed25519"}, inputs[1:]...)
		if err == nil || !strings.Contains(err.Error(), inputs[0]) {
			t.Fatalf("expected %q, got %v", inputs[0], err)
		}

		files, err := os.ReadDir(directory)
		if err != nil || len(files) != 0 {
			t.Fatalf("failed prompt left files: %v, %v", files, err)
		}
	}
}

func encryptedPair(t *testing.T, prefix string, options []string, inputs ...string) error {
	t.Helper()

	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}

	defer master.Close()

	err = unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0)
	if err != nil {
		t.Fatal(err)
	}

	number, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}

	terminal, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}

	defer terminal.Close()

	originalInput := os.Stdin
	originalError := os.Stderr

	os.Stdin = terminal
	os.Stderr = terminal

	defer func() {
		os.Stdin = originalInput
		os.Stderr = originalError
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	result := make(chan error, 1)

	go func() {
		args := append([]string{"rngx", "key", "--encrypt", "-o", prefix}, options...)
		result <- commandWithDiscovery(io.Discard, noSources).Run(ctx, args)
		close(result)
	}()

	defer func() {
		cancel()
		<-result
	}()

	prompts := []string{"Password: ", "\r\nConfirm password: "}

	for index, input := range inputs {
		prompt := make([]byte, len(prompts[index]))

		err = master.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err != nil {
			t.Fatal(err)
		}

		_, err = io.ReadFull(master, prompt)
		if err != nil || string(prompt) != prompts[index] {
			t.Fatalf("unexpected prompt: %q, %v", prompt, err)
		}

		state, err := unix.IoctlGetTermios(int(terminal.Fd()), unix.TCGETS)
		if err != nil || state.Lflag&unix.ECHO != 0 {
			t.Fatalf("password echo enabled: %v", err)
		}

		_, err = io.WriteString(master, input)
		if err != nil {
			t.Fatal(err)
		}
	}

	err = <-result

	state, stateErr := unix.IoctlGetTermios(int(terminal.Fd()), unix.TCGETS)
	if stateErr != nil || state.Lflag&unix.ECHO == 0 {
		t.Fatalf("terminal echo not restored: %v", stateErr)
	}

	return err
}
