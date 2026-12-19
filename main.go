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
	accepted, rejected, physical uint64
	fresh                        uint64
}

var log = minimal.New(minimal.ToStdErr())

func (unbufferedWriter) Close() error {
	return nil
}

func (summary *diagnostics) report(status provider.Status) {
	source := status.Source
	assurance := status.Assurance()
	checks := "incomplete"

	if status.FreshBytes > 0 {
		checks = "activity,series-replay"

		if source.Kind != provider.Observation {
			checks = "repetition,proportion,words,lanes,bias(64/512/2048),periodicity,replay"
		}
	}

	bound := "unverified"

	bits := status.EntropyBits()
	if bits > 0 {
		bound = fmt.Sprintf(">=%d bits/%d B", bits, provider.InputBytes)
	}

	detail := fmt.Sprintf("%q [%s, group=%q, provenance=%q, assurance=%s, entropy=%s]", source.Name, source.Kind, source.Group, source.Provenance(), assurance, bound)
	detail += fmt.Sprintf(" method=%q samples=%d fresh_bytes=%d checks=%s duration=%s", status.Method, status.Samples, status.FreshBytes, checks, status.Duration)

	if source.Exclusion != "" {
		detail += fmt.Sprintf(" physical_exclusion=%q", source.Exclusion)
	}

	if assurance == provider.Rejected {
		summary.rejected++
		log.Warnf("%s: rejected: %v\n", detail, status.Err)

		return
	}

	summary.accepted++
	summary.fresh += uint64(status.FreshBytes)

	if assurance == provider.Validated || assurance == provider.Qualified {
		summary.physical++
	}

	log.Infof("%s: passed\n", detail)
}

func (summary *diagnostics) finish(physical, probe bool, err error) {
	mode := "secure"
	method := "SHA3-256 local input + mandatory OS randomness (48 B/seed), HMAC_DRBG-SHA-256"
	status := "success"

	if physical {
		mode = "physical"
		method = fmt.Sprintf("SHA3-256, %d fresh B/source/block, no expansion", provider.InputBytes)
	}

	if probe {
		status = "probe-only"
	}

	if err != nil {
		status = "failed"
	}

	log.Infof("mode=%s status=%s conditioning=%q accepted=%d rejected=%d physical_windows=%d accepted_fresh_bytes=%d entropy=unverified sha3_full_entropy_target=%d bits/block\n", mode, status, method, summary.accepted, summary.rejected, summary.physical, summary.fresh, provider.TargetBits)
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
			physical := command.Bool("physical")
			verbose := command.Bool("verbose")

			var summary diagnostics

			if command.Bool("sources") {
				results := provider.Collect(ctx, sources)
				provider.Clear(results)

				for index := range results {
					summary.report(results[index].Status)
				}

				summary.finish(physical, true, ctx.Err())

				return ctx.Err()
			}

			stream := generator.Generator{Sources: sources}

			if verbose {
				stream.Report = summary.report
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
				summary.finish(physical, false, err)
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
