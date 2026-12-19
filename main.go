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

type diagnostics struct {
	generator.Stats
	accepted, rejected, collected, hardwareRead uint64
	stdout                                      countingWriter
	rows                                        map[string]*sourceRow
	families                                    map[string][]*sourceRow
	groups                                      []string
	losses                                      uint64
}

type countingWriter struct {
	output io.Writer
	bytes  uint64
}

var log = minimal.New(minimal.ToStdErr())

func (unbufferedWriter) Close() error {
	return nil
}

func (writer *countingWriter) Write(data []byte) (int, error) {
	written, err := writer.output.Write(data)
	writer.bytes += uint64(written)

	return written, err
}

func (summary *diagnostics) line(physical, probe bool, err error) string {
	mode := "secure"
	status := "success"
	detail := ""

	switch {
	case probe:
		mode = "probe"
		status = "probe-only"
		detail = "conditioning=none local_entropy=unverified"
	case physical:
		mode = "physical"
		minimum := summary.Minimum
		bound := "unverified"

		switch minimum {
		case "":
			minimum = "none"
			bound = "none"
		case provider.Validated:
			bound = fmt.Sprintf(">=%d bits/%d B", summary.BoundBits, provider.InputBytes)
		}

		detail = fmt.Sprintf("conditioning=SHA3-256 minimum_assurance=%s contributor_losses=%d input_entropy_bound=%q sha3_full_entropy_target=%d bits/block", minimum, summary.ContributorLosses, bound, provider.TargetBits)
	default:
		detail = fmt.Sprintf("conditioning=%q os_seed_bytes=%d contributor_losses=%d local_entropy=unverified", "SHA3-256 local input + mandatory OS randomness, HMAC_DRBG-SHA-256", summary.OSSeedBytes, summary.losses)
	}

	if err != nil {
		status = "failed"
	}

	return fmt.Sprintf("mode=%s status=%s %s accepted=%d rejected=%d hardware_read_bytes=%d collected_bytes=%d consumed_bytes=%d output_bytes=%d stdout_bytes=%d", mode, status, detail, summary.accepted, summary.rejected, summary.hardwareRead, summary.collected, summary.ConsumedBytes, summary.OutputBytes, summary.stdout.bytes)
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
				Usage:   "summarize contributions and generation on stderr",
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

			var summary diagnostics

			verbose := command.Bool("verbose")
			destination := output

			if verbose {
				summary.stdout.output = output
				destination = &summary.stdout
			}

			writer, err := outputEncoder(destination, command.String("encoding"))
			if err != nil {
				return err
			}

			sources := provider.DiscoverContext(ctx)
			physical := command.Bool("physical")

			if command.Bool("sources") {
				results := provider.Collect(ctx, sources)
				provider.Clear(results)

				for index := range results {
					summary.report(results[index].Status)
				}

				summary.display(os.Stderr, physical, true, ctx.Err())

				return ctx.Err()
			}

			stream := generator.Generator{Sources: sources}

			if verbose {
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
				summary.display(os.Stderr, physical, false, err)
			}

			return err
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
