// Command fswatch-server is the central fswatch server (separate entry point from fswatch-agent).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/fswatch-agent/server"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "fswatch-server:", err)
		os.Exit(1)
	}
}

func dsnFlag(fs *flag.FlagSet) *string {
	return fs.String("pg-dsn", "", "PostgreSQL DSN (prefer the FSWATCH_PG_DSN environment variable to keep credentials out of process listings)")
}

func resolveDSN(v string) (string, error) {
	if v == "" {
		v = os.Getenv("FSWATCH_PG_DSN")
	}
	if v == "" {
		return "", errors.New("PostgreSQL DSN required (--pg-dsn or FSWATCH_PG_DSN)")
	}
	return v, nil
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return errors.New("missing command")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	switch args[0] {
	case "init-pki":
		fs := flag.NewFlagSet("init-pki", flag.ContinueOnError)
		dir := fs.String("dir", "./server-pki", "PKI directory (keep separate from database backups)")
		hosts := fs.String("hosts", "localhost,127.0.0.1", "Comma-separated server DNS names/IPs for the server certificate")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if err := server.InitPKI(*dir, strings.Split(*hosts, ",")); err != nil {
			return err
		}
		fmt.Printf("PKI initialized in %s (distribute ca.crt to agents as --server-ca)\n", *dir)
		return nil

	case "migrate":
		fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
		dsn := dsnFlag(fs)
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		d, err := resolveDSN(*dsn)
		if err != nil {
			return err
		}
		db, err := server.OpenDB(ctx, d)
		if err != nil {
			return err
		}
		db.Close()
		fmt.Printf("schema at version %d\n", server.SchemaVersion())
		return nil

	case "create-org":
		fs := flag.NewFlagSet("create-org", flag.ContinueOnError)
		dsn := dsnFlag(fs)
		name := fs.String("name", "", "Organization name")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		d, err := resolveDSN(*dsn)
		if err != nil {
			return err
		}
		db, err := server.OpenDB(ctx, d)
		if err != nil {
			return err
		}
		defer db.Close()
		st := server.NewStore(db)
		org, err := st.CreateOrganization(ctx, *name)
		if err != nil {
			return err
		}
		tok, err := st.CreateAPIToken(ctx, org.OrgID, "bootstrap-admin", server.RoleAdmin)
		if err != nil {
			return err
		}
		fmt.Printf("org_id=%s\nadmin_api_token=%s\n(store the token securely; it is shown only once)\n", org.OrgID, tok)
		return nil

	case "create-token":
		fs := flag.NewFlagSet("create-token", flag.ContinueOnError)
		dsn := dsnFlag(fs)
		org := fs.String("org", "", "Organization ID")
		name := fs.String("name", "", "Token name")
		role := fs.String("role", "VIEWER", "ADMIN | ANALYST | VIEWER")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		d, err := resolveDSN(*dsn)
		if err != nil {
			return err
		}
		db, err := server.OpenDB(ctx, d)
		if err != nil {
			return err
		}
		defer db.Close()
		tok, err := server.NewStore(db).CreateAPIToken(ctx, *org, *name, server.Role(strings.ToUpper(*role)))
		if err != nil {
			return err
		}
		fmt.Println(tok)
		return nil

	case "create-enrollment-token":
		fs := flag.NewFlagSet("create-enrollment-token", flag.ContinueOnError)
		dsn := dsnFlag(fs)
		org := fs.String("org", "", "Organization ID")
		ttl := fs.Duration("ttl", 24*time.Hour, "Token lifetime")
		groups := fs.String("groups", "", "Comma-separated group IDs assigned at enrollment")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		d, err := resolveDSN(*dsn)
		if err != nil {
			return err
		}
		db, err := server.OpenDB(ctx, d)
		if err != nil {
			return err
		}
		defer db.Close()
		var gs []string
		for _, g := range strings.Split(*groups, ",") {
			if g = strings.TrimSpace(g); g != "" {
				gs = append(gs, g)
			}
		}
		tok, exp, err := server.NewStore(db).CreateEnrollmentToken(ctx, *org, "cli", *ttl, gs)
		if err != nil {
			return err
		}
		fmt.Printf("enrollment_token=%s\nexpires_at=%s\n", tok, exp.Format(time.RFC3339))
		return nil

	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		dsn := dsnFlag(fs)
		pkiDir := fs.String("pki-dir", "./server-pki", "PKI directory")
		grpcAddr := fs.String("grpc-addr", ":8443", "Agent mTLS gRPC listen address")
		httpAddr := fs.String("https-addr", "127.0.0.1:8444", "Administration HTTPS API listen address (expose only via VPN / secure tunnel)")
		natsURL := fs.String("nats-url", "", "External NATS URL (internal network only)")
		natsEmbedded := fs.Bool("nats-embedded", false, "Run an embedded single-node NATS JetStream server")
		natsListen := fs.String("nats-listen", "127.0.0.1:4222", "Embedded NATS listen address (loopback/private only)")
		natsStore := fs.String("nats-store-dir", "./nats-data", "Embedded NATS JetStream storage directory")
		streamMax := fs.Int64("stream-max-bytes", 4<<30, "JetStream event stream capacity in bytes")
		replicas := fs.Int("stream-replicas", 1, "JetStream replicas (use 3 with a NATS cluster for HA)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		d, err := resolveDSN(*dsn)
		if err != nil {
			return err
		}
		url := *natsURL
		if *natsEmbedded {
			ns, u, err := server.StartEmbeddedNATS(*natsListen, *natsStore)
			if err != nil {
				return err
			}
			defer ns.Shutdown()
			url = u
		}
		if url == "" {
			return errors.New("NATS required: --nats-url or --nats-embedded")
		}
		srv, err := server.New(ctx, server.Config{
			PostgresDSN: d, PKIDir: *pkiDir, GRPCAddr: *grpcAddr, HTTPAddr: *httpAddr, Logger: log,
			Bus: server.BusConfig{URL: url, StreamMaxBytes: *streamMax, Replicas: *replicas},
		})
		if err != nil {
			return err
		}
		defer srv.Close()
		return srv.Run(ctx)

	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	fmt.Println(`fswatch-server — central fleet, ingestion, alerting and administration server

  fswatch-server init-pki [--dir ./server-pki] [--hosts server.example.com,10.0.0.5]
  fswatch-server migrate                       (FSWATCH_PG_DSN)
  fswatch-server create-org --name <name>      (prints org_id and a one-time admin API token)
  fswatch-server create-token --org <id> --name <n> --role ADMIN|ANALYST|VIEWER
  fswatch-server create-enrollment-token --org <id> [--ttl 24h] [--groups linux,prod]
  fswatch-server serve [--pki-dir ./server-pki] [--grpc-addr :8443] [--https-addr 127.0.0.1:8444]
                       (--nats-url nats://10.0.0.2:4222 | --nats-embedded [--nats-store-dir ./nats-data])`)
}
