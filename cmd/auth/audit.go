package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/baseveo/baseveo-auth/internal/audit"
	"github.com/baseveo/baseveo-auth/internal/config"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

const auditUsage = "usage: auth audit export [--format jsonl|csv] [--after ID]"

// runAudit runs "auth audit export", which writes the audit log, oldest event first, to the
// standard output. No HTTP route reads it: whoever may run a command in the service's container
// may read the log, and nobody else.
func runAudit(arguments []string) error {
	if len(arguments) == 0 || arguments[0] != "export" {
		return errors.New(auditUsage)
	}
	flags := flag.NewFlagSet("auth audit export", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	format := flags.String("format", "jsonl", "")
	after := flags.Int64("after", 0, "")
	if err := flags.Parse(arguments[1:]); err != nil {
		return fmt.Errorf("%w (%s)", err, auditUsage)
	}
	if flags.NArg() > 0 {
		return errors.New(auditUsage)
	}
	output := bufio.NewWriter(os.Stdout)
	writer, err := audit.NewWriter(*format, output)
	if err != nil {
		return err
	}

	settings, err := config.Load(os.LookupEnv)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := pgxpool.New(ctx, settings.DatabaseURL)
	if err != nil {
		return fmt.Errorf("create database pool: %w", err)
	}
	defer pool.Close()
	if err := postgres.NewStore(pool).ExportEvents(ctx, *after, writer.Write); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	return output.Flush()
}
