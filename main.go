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

	"github.com/coalaura/plain/minimal"
	"github.com/urfave/cli/v3"

	"github.com/coalaura/rngx/internal/generator"
	"github.com/coalaura/rngx/internal/provider"
)

type unbufferedWriter struct {
	io.Writer
}

var log = minimal.New(minimal.ToStdErr())

func (unbufferedWriter) Close() error {
	return nil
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
				Usage: "require fresh SHA3-256 conditioned RDSEED or /dev/hwrng batches without expansion",
			},
			&cli.BoolFlag{
				Name:  "sources",
				Usage: "probe local sources and report health on stderr, then exit",
			},
			&cli.BoolFlag{
				Name:    "verbose",
				Aliases: []string{"v"},
				Usage:   "report source health on stderr while generating",
			},
		},
		Action: func(ctx context.Context, command *cli.Command) error {
			if command.Args().Present() {
				return errors.New("unexpected argument: use --bytes to specify a byte count")
			}

			count := command.Int64("bytes")
			if count < 0 {
				return errors.New("byte count must be non-negative")
			}

			writer, err := outputEncoder(output, command.String("encoding"))
			if err != nil {
				return err
			}

			sources := provider.DiscoverContext(ctx)

			if command.Bool("sources") {
				results := provider.Collect(ctx, sources)
				provider.Clear(results)

				for index := range results {
					report(results[index].Status)
				}

				return ctx.Err()
			}

			stream := generator.Generator{Sources: sources}

			if command.Bool("verbose") {
				stream.Report = report
			}

			generate := stream.Secure

			if command.Bool("physical") {
				generate = stream.Physical
			}

			err = generate(ctx, writer, count)
			if err != nil {
				return err
			}

			return writer.Close()
		},
	}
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

func report(status provider.Status) {
	source := status.Source
	detail := fmt.Sprintf("%q [%s, group=%s, samples=%d, duration=%s] %s", source.Name, source.Kind, source.Group, status.Samples, status.Duration, status.Method)

	if source.Exclusion != "" {
		detail += " (excluded from physical: " + source.Exclusion + ")"
	}

	if status.Err != nil {
		log.Warnf("%s: skipped: %v\n", detail, status.Err)

		return
	}

	log.Infof("%s: passed\n", detail)
}
