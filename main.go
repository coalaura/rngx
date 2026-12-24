package main

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"

	"github.com/coalaura/plain/minimal"
	"github.com/urfave/cli/v3"

	"github.com/coalaura/rngx/internal/generator"
	"github.com/coalaura/rngx/internal/provider"
)

type unbufferedWriter struct {
	io.Writer
}

type countingWriter struct {
	output io.Writer
	bytes  uint64
}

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
	return &cli.Command{
		Name:            "rngx",
		Usage:           "Write random bytes to stdout",
		Description:     "Secure mode combines OS randomness and SHA3-256 conditioned local samples using HMAC_DRBG-SHA-256. Physical mode depends entirely on the hardware and its drivers. Health checks cannot establish unpredictability.",
		Writer:          os.Stderr,
		ErrWriter:       os.Stderr,
		HideHelpCommand: true,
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
				Usage:   "output encoding: raw, hex, base32, base64, or base64url (unpadded)",
				Value:   "raw",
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
		Action: func(ctx context.Context, command *cli.Command) error {
			if command.Args().Present() {
				return errors.New("unexpected argument: use --bytes to specify a byte count")
			}

			if command.Bool("version") {
				_, err := fmt.Fprintln(output, command.Name, "version", buildVersion())

				return err
			}

			count := command.Int64("bytes")
			if count < 0 {
				return errors.New("byte count must be non-negative")
			}

			var summary diagnostics

			verbose := command.Bool("verbose")
			destination := output

			if verbose {
				summary.stdout.output = output
				destination = &summary.stdout
			}

			encoding := command.String("encoding")

			writer, err := outputEncoder(destination, encoding)
			if err != nil {
				return err
			}

			sources, issues := provider.DiscoverWithDiagnostics(ctx)
			physical := command.Bool("physical")

			if command.Bool("sources") {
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

			generate := stream.Secure

			if physical {
				generate = stream.Physical
			}

			err = generate(ctx, writer, count)
			if err == nil {
				err = writer.Close()
			}

			if verbose {
				summary.generation(os.Stderr, physical, count, encoding, err)
			}

			return err
		},
	}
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
