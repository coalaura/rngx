package main

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"runtime/debug"

	"github.com/coalaura/plain/minimal"
	"github.com/urfave/cli/v3"

	"github.com/coalaura/rngx/internal/generator"
	"github.com/coalaura/rngx/internal/provider"
)

const keyDescription = `Keys:
  PQ signatures:
    ml-dsa-44, ml-dsa-65, ml-dsa-87

    slh-dsa-sha2-128s, slh-dsa-sha2-128f
    slh-dsa-sha2-192s, slh-dsa-sha2-192f
    slh-dsa-sha2-256s, slh-dsa-sha2-256f
    slh-dsa-shake-128s, slh-dsa-shake-128f
    slh-dsa-shake-192s, slh-dsa-shake-192f
    slh-dsa-shake-256s, slh-dsa-shake-256f

  PQ encapsulation:
    ml-kem-512, ml-kem-768, ml-kem-1024

  Hybrid signatures:
    ml-dsa-44-ed25519, ml-dsa-44-ecdsa-p256
    ml-dsa-65-ed25519, ml-dsa-65-ecdsa-p256
    ml-dsa-65-ecdsa-p384, ml-dsa-87-ecdsa-p384
    ml-dsa-87-ecdsa-p521

  Deprecated:
    ed25519, x25519
    ecdsa-p256, ecdsa-p384, ecdsa-p521

Formats:
  pem (default), der, openssh`

type unbufferedWriter struct {
	io.Writer
}

type countingWriter struct {
	output io.Writer
	bytes  uint64
}

type discovery func(context.Context) ([]provider.Source, []provider.DiscoveryIssue)

var (
	log     = minimal.New(minimal.ToStdErr())
	version string
)

func (unbufferedWriter) Close() error {
	return nil
}

func (writer *countingWriter) Write(data []byte) (int, error) {
	written, err := writer.output.Write(data)
	writer.bytes += uint64(written)

	return written, err
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	err := command(os.Stdout).Run(ctx, os.Args)
	cancel()

	if err != nil {
		log.Errorln(err)
		os.Exit(1)
	}
}

func command(output io.Writer) *cli.Command {
	return commandWithDiscovery(output, provider.DiscoverWithDiagnostics)
}

func commandWithDiscovery(output io.Writer, discover discovery) *cli.Command {
	action := func(ctx context.Context, command *cli.Command) error {
		return run(ctx, command, output, discover)
	}

	return &cli.Command{
		Name:            "rngx",
		Usage:           "Generate random bytes or a key pair",
		Description:     "Secure mode combines OS randomness and SHA3-256 conditioned local samples using HMAC_DRBG-SHA-256. Physical mode depends entirely on the hardware and its drivers. Health checks cannot establish unpredictability.",
		Writer:          os.Stderr,
		ErrWriter:       os.Stderr,
		HideHelpCommand: true,
		Commands: []*cli.Command{
			{
				Name:        "key",
				Usage:       "Write a private key and its public key",
				ArgsUsage:   "<algorithm> -o <prefix>",
				Description: keyDescription,
				Action:      action,
			},
		},
		Flags: []cli.Flag{
			&cli.Int64Flag{
				Name:    "bytes",
				Aliases: []string{"n"},
				Usage:   "number of random bytes to generate before encoding",
				Config:  cli.IntegerConfig{Base: 10},
				Value:   32,
			},
			&cli.StringFlag{
				Name:    "encoding",
				Aliases: []string{"e"},
				Usage:   "bytes: raw (default), hex, base32, base64, base64url (unpadded); keys: pem (default), der, openssh",
			},
			&cli.StringFlag{
				Name:    "output",
				Aliases: []string{"o"},
				Usage:   "new output file for bytes, or required filename prefix for keys",
			},
			&cli.BoolFlag{
				Name:  "encrypt",
				Usage: "prompt twice for a password and encrypt the private key",
			},
			&cli.Int64Flag{
				Name:        "iterations",
				Usage:       "password derivation rounds for --encrypt",
				Config:      cli.IntegerConfig{Base: 10},
				DefaultText: "600000 for pem/der, 24 for openssh",
			},
			&cli.BoolFlag{
				Name:  "physical",
				Usage: "require qualified physical hardware and complete 2 KiB windows; SHA3-256 without expansion",
			},
			&cli.BoolFlag{
				Name:  "sources",
				Usage: "probe local sources and report health on stderr, then exit",
			},
			&cli.BoolFlag{
				Name:    "verbose",
				Aliases: []string{"v"},
				Usage:   "show generation summaries or extended source details on stderr",
			},
			&cli.BoolFlag{
				Name:  "version",
				Usage: "print the version and exit",
			},
		},
		Action: action,
	}
}

func run(ctx context.Context, command *cli.Command, output io.Writer, discover discovery) error {
	var (
		summary    diagnostics
		algorithm  keyAlgorithm
		encryption keyEncryption
		writer     io.WriteCloser
		err        error
	)

	key := command.Name == "key"
	path := command.String("output")
	encoding := command.String("encoding")
	count := command.Int64("bytes")
	physical := command.Bool("physical")
	verbose := command.Bool("verbose")
	probe := command.Bool("sources")
	versionOnly := command.Bool("version")

	if key {
		if command.IsSet("bytes") || probe || versionOnly {
			return errors.New("key generation does not accept --bytes, --sources or --version; the algorithm determines key size")
		}

		if command.NArg() != 1 {
			return errors.New("expected one algorithm: rngx key <algorithm> -o <prefix>")
		}

		name := command.Args().First()

		algorithm, err = findAlgorithm(name)
		if err != nil {
			return err
		}

		if path == "" {
			return errors.New("key generation requires a filename prefix (--output/-o)")
		}

		if !command.IsSet("encoding") {
			encoding = "pem"
		}

		switch encoding {
		case "pem", "der":
		case "openssh":
			if algorithm.sshName == "" {
				return fmt.Errorf("%s does not support openssh encoding (use pem or der)", name)
			}
		default:
			return fmt.Errorf("unsupported key encoding %q (use pem, der or openssh)", encoding)
		}

		if command.Bool("encrypt") {
			encryption.iterations = 600000

			if encoding == "openssh" {
				encryption.iterations = 24
			}

			if command.IsSet("iterations") {
				iterations := command.Int64("iterations")
				if iterations < 1 || iterations > math.MaxInt32 {
					return errors.New("--iterations must be between 1 and 2147483647")
				}

				// Match x/crypto/ssh's maximum accepted bcrypt round count.
				if encoding == "openssh" && iterations > 2048 {
					return errors.New("--iterations cannot exceed 2048 for openssh")
				}

				encryption.iterations = int(iterations)
			}
		} else if command.IsSet("iterations") {
			return errors.New("--iterations requires --encrypt")
		}

		summary.algorithm = name
		count = int64(algorithm.drawSize(encoding) + encryption.randomSize(encoding))
	} else {
		if command.IsSet("encrypt") || command.IsSet("iterations") {
			return errors.New("--encrypt and --iterations require key generation")
		}

		if command.Args().Present() {
			return errors.New("unexpected argument: use --bytes to specify a byte count")
		}

		if command.IsSet("output") && (probe || versionOnly || path == "") {
			return errors.New("--output requires a filename and cannot be used with --sources or --version")
		}

		if versionOnly {
			if probe || physical || command.IsSet("bytes") || command.IsSet("encoding") {
				return errors.New("--version cannot be combined with source discovery or generation options")
			}

			_, err = fmt.Fprintln(output, command.Name, "version", buildVersion())

			return err
		}

		if count < 0 {
			return errors.New("byte count must be non-negative")
		}

		if !command.IsSet("encoding") {
			encoding = "raw"
		}

		writer, err = outputEncoder(&summary.destination, encoding)
		if err != nil {
			return err
		}
	}

	sources, issues := discover(ctx)

	if probe {
		summary.prepare(sources, verbose)
		summary.issues = issues

		results := provider.Collect(ctx, sources)
		provider.Clear(results)

		for index := range results {
			summary.report(results[index].Status)
		}

		summary.inventory(os.Stderr, ctx.Err())

		return ctx.Err()
	}

	stream := generator.Generator{Sources: sources}

	if verbose {
		summary.prepare(sources, false)

		stream.Report = summary.report
		stream.Consumed = summary.consume
		stream.Stats = &summary.Stats
	}

	request := stream.Request(physical)

	if key {
		err = algorithm.write(ctx, request.Generate, path, encoding, &encryption, &summary)
	} else {
		summary.destination.output = output
		summary.file = path != ""

		err = writeBytes(ctx, request.Generate, &summary.destination, path, writer, count)
	}

	if verbose {
		summary.generation(os.Stderr, physical, count, encoding, err)
	}

	return err
}

func writeBytes(ctx context.Context, draw drawBytes, destination *countingWriter, path string, writer io.WriteCloser, count int64) (err error) {
	if path != "" {
		var out outputs

		defer out.finish(&err)

		destination.output, err = out.create(path)
		if err != nil {
			return err
		}
	}

	err = draw(ctx, writer, count)
	if err != nil {
		return err
	}

	err = writer.Close()
	if err != nil {
		return err
	}

	return ctx.Err()
}

func buildVersion() string {
	if version != "" {
		return version
	}

	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" {
		return "(devel)"
	}

	return info.Main.Version
}

func outputEncoder(output io.Writer, encoding string) (io.WriteCloser, error) {
	switch encoding {
	case "raw":
		return unbufferedWriter{output}, nil
	case "hex":
		return unbufferedWriter{hex.NewEncoder(output)}, nil
	case "base32":
		return base32.NewEncoder(base32.StdEncoding, output), nil
	case "base64":
		return base64.NewEncoder(base64.StdEncoding, output), nil
	case "base64url":
		return base64.NewEncoder(base64.RawURLEncoding, output), nil
	default:
		return nil, fmt.Errorf("unsupported output encoding %q (use raw, hex, base32, base64, or base64url)", encoding)
	}
}
