package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fswatch-agent/agentsync"
	"github.com/fswatch-agent/configuration"
	"github.com/fswatch-agent/controlplane"
	"github.com/fswatch-agent/core"
)

func main() {
	if err := runCLI(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "fswatch-agent error: %v\n", err)
		os.Exit(1)
	}
}

func runCLI(args []string) error {
	ctx, stop := core.SignalContext(context.Background())
	defer stop()

	if len(args) == 0 {
		return runServiceMode(ctx, nil)
	}

	switch args[0] {
	case "service":
		return runServiceMode(ctx, args[1:])
	case "ui":
		return runUIMode(ctx, args[1:])
	case "status":
		return runStatusOrDiagnostics(ctx, "GetStatus", args[1:])
	case "diagnostics":
		return runStatusOrDiagnostics(ctx, "GetDiagnostics", args[1:])
	case "admin":
		return runAdminMode(ctx, args[1:])
	case "config":
		return runConfigMode(ctx, args[1:])
	case "-h", "--help", "help":
		printUsage()
		return nil
	default:
		if strings.HasPrefix(args[0], "-") {
			return runLegacyOrHelp(ctx, args)
		}
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func defaultPaths(stateDir, dbPath string) (string, string) {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = "./data"
	}
	if strings.TrimSpace(dbPath) == "" {
		dbPath = filepath.Join(stateDir, "activity.db")
	}
	return stateDir, dbPath
}

func runServiceMode(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "./data", "State directory containing IPC token, socket, and logs")
	dbPath := fs.String("db", "", "Path to authoritative SQLite WAL database (defaults to <state-dir>/activity.db)")
	ipcAddr := fs.String("ipc", "", "Local authenticated IPC endpoint (Unix socket path or Windows named pipe)")
	serverAddr := fs.String("server", "", "Optional fswatch-server gRPC address (host:port); empty = standalone agent")
	serverName := fs.String("server-name", "", "TLS name of the fswatch-server certificate (defaults to the --server host)")
	serverCA := fs.String("server-ca", "", "fswatch-server CA certificate (PEM) used to authenticate the server at enrollment")
	enrollToken := fs.String("enroll-token", "", "One-time enrollment token (prefer FSWATCH_ENROLL_TOKEN); unused once enrolled")
	syncReconnect := fs.Duration("sync-reconnect", agentsync.DefaultReconnectInterval, "Server reconnect interval (jittered)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	sDir, dPath := defaultPaths(*stateDir, *dbPath)
	if strings.TrimSpace(*serverAddr) != "" {
		stopSync, err := startServerSync(ctx, agentsync.Config{
			ServerAddr: *serverAddr, ServerName: *serverName, ServerCAFile: *serverCA,
			EnrollmentToken: firstNonEmpty(*enrollToken, os.Getenv("FSWATCH_ENROLL_TOKEN")),
			StateDir:        sDir, DBPath: dPath, IPCAddr: *ipcAddr, ReconnectInterval: *syncReconnect,
		})
		if err != nil {
			return err
		}
		defer stopSync()
	}
	return core.RunServiceFromSQLite(ctx, dPath, sDir, *ipcAddr, newPlatformCollector, newDirectoryBrowser)
}

// startServerSync runs the optional central-server sync client next to the local service. Sync
// failures never stop local monitoring: the client reconnects in the background.
func startServerSync(ctx context.Context, cfg agentsync.Config) (func(), error) {
	applier := &agentsync.LazyManagerApplier{DBPath: cfg.DBPath, StateDir: cfg.StateDir, IPCAddr: cfg.IPCAddr}
	cfg.Applier = applier
	agent, err := agentsync.New(cfg)
	if err != nil {
		return nil, err
	}
	syncCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = agent.Run(syncCtx)
	}()
	return func() {
		cancel()
		<-done
		_ = agent.Close()
		_ = applier.Close()
	}, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func runUIMode(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "./data", "State directory containing IPC token and socket")
	dbPath := fs.String("db", "", "Path to authoritative SQLite WAL database (defaults to <state-dir>/activity.db)")
	ipcAddr := fs.String("ipc", "", "Local authenticated IPC endpoint")
	bindAddr := fs.String("bind", "", "HTTP/HTTPS listen address (defaults to 127.0.0.1:8787)")
	tlsCert := fs.String("tls-cert", "", "TLS server certificate PEM file for remote/HTTPS mode")
	tlsKey := fs.String("tls-key", "", "TLS private key PEM file for remote/HTTPS mode")
	tlsClientCA := fs.String("tls-client-ca", "", "Client CA PEM file when mutual TLS is required")
	if err := fs.Parse(args); err != nil {
		return err
	}
	sDir, dPath := defaultPaths(*stateDir, *dbPath)
	srv, err := controlplane.NewServer(controlplane.Options{
		DBPath:          dPath,
		StateDir:        sDir,
		IPCAddr:         *ipcAddr,
		BindAddr:        *bindAddr,
		TLSCertFile:     *tlsCert,
		TLSKeyFile:      *tlsKey,
		TLSClientCAFile: *tlsClientCA,
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	return srv.ListenAndServe(ctx)
}

func runStatusOrDiagnostics(ctx context.Context, action string, args []string) error {
	fs := flag.NewFlagSet(strings.ToLower(action), flag.ContinueOnError)
	stateDir := fs.String("state-dir", "./data", "State directory containing IPC token and socket")
	ipcAddr := fs.String("ipc", "", "Local authenticated IPC endpoint")
	if err := fs.Parse(args); err != nil {
		return err
	}
	resp, err := core.CallServiceIPC(ctx, *stateDir, *ipcAddr, action)
	if err != nil {
		return fmt.Errorf("query privileged monitoring service (%s): %w", action, err)
	}
	if !resp.OK {
		return fmt.Errorf("service reported error: %s", resp.Error)
	}
	var pretty any
	if json.Unmarshal(resp.Payload, &pretty) == nil {
		out, _ := json.MarshalIndent(pretty, "", "  ")
		fmt.Println(string(out))
		return nil
	}
	fmt.Println(string(resp.Payload))
	return nil
}

func runAdminMode(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "bootstrap" {
		return errors.New("usage: fswatch-agent admin bootstrap --username <admin> [--password <secret> | FSWATCH_BOOTSTRAP_PASSWORD]")
	}
	fs := flag.NewFlagSet("admin bootstrap", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "./data", "State directory")
	dbPath := fs.String("db", "", "Path to SQLite WAL database")
	username := fs.String("username", "", "Initial Administrator username")
	password := fs.String("password", "", "Initial Administrator password (minimum 12 characters; or use FSWATCH_BOOTSTRAP_PASSWORD / stdin)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	sDir, dPath := defaultPaths(*stateDir, *dbPath)
	pass := *password
	if pass == "" {
		pass = os.Getenv("FSWATCH_BOOTSTRAP_PASSWORD")
	}
	if pass == "" {
		fmt.Fprint(os.Stderr, "Enter administrator password (min 12 chars): ")
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil && line == "" {
			return fmt.Errorf("read password: %w", err)
		}
		pass = strings.TrimRight(line, "\r\n")
	}

	repo, err := configuration.OpenRepository(dPath)
	if err != nil {
		return err
	}
	defer repo.Close()

	_ = sDir // state-dir used when deriving default dbPath
	acc, err := repo.BootstrapAdmin(ctx, *username, pass)
	if err != nil {
		return err
	}
	fmt.Printf("Bootstrapped administrator %q (user_id=%s) in %s\n", acc.Username, acc.UserID, dPath)
	return nil
}

func runConfigMode(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fswatch-agent config <export|import> [flags]")
	}
	switch args[0] {
	case "export":
		fs := flag.NewFlagSet("config export", flag.ContinueOnError)
		stateDir := fs.String("state-dir", "./data", "State directory")
		dbPath := fs.String("db", "", "Path to SQLite WAL database")
		outFile := fs.String("file", "", "Destination YAML file (writes stdout if omitted)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		_, dPath := defaultPaths(*stateDir, *dbPath)
		repo, err := configuration.OpenRepository(dPath)
		if err != nil {
			return err
		}
		defer repo.Close()
		raw, err := repo.ExportYAML(ctx)
		if err != nil {
			return err
		}
		if *outFile != "" {
			return os.WriteFile(*outFile, raw, 0o600)
		}
		fmt.Print(string(raw))
		return nil

	case "import":
		fs := flag.NewFlagSet("config import", flag.ContinueOnError)
		stateDir := fs.String("state-dir", "./data", "State directory")
		dbPath := fs.String("db", "", "Path to SQLite WAL database")
		inFile := fs.String("file", "", "Source YAML file to import into SQLite")
		actor := fs.String("actor", "cli-import", "Audit username recorded for import")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *inFile == "" {
			return errors.New("--file is required for config import")
		}
		raw, err := os.ReadFile(*inFile)
		if err != nil {
			return err
		}
		_, dPath := defaultPaths(*stateDir, *dbPath)
		repo, err := configuration.OpenRepository(dPath)
		if err != nil {
			return err
		}
		defer repo.Close()
		rev, err := repo.ImportYAML(ctx, raw, *actor)
		if err != nil {
			return err
		}
		fmt.Printf("Imported configuration revision %d into %s (run service/apply to activate live collectors)\n", rev.Revision, dPath)
		return nil

	default:
		return fmt.Errorf("unknown config subcommand %q (expected export or import)", args[0])
	}
}

func runLegacyOrHelp(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("fswatch-agent", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Optional legacy YAML configuration path")
	if err := fs.Parse(args); err != nil {
		printUsage()
		return err
	}
	if strings.TrimSpace(*cfgPath) != "" {
		return core.Run(ctx, *cfgPath, newPlatformCollector)
	}
	printUsage()
	return nil
}

func printUsage() {
	fmt.Println(`fswatch-agent — Cross-Platform Filesystem Integrity & Access Attempt Monitor

Modes:
  fswatch-agent service [--state-dir ./data] [--db ./data/activity.db] [--ipc <addr>]
                        [--server host:8443 --server-ca ca.crt [--enroll-token <token>]]
      Run the privileged filesystem monitoring service from SQLite WAL + local IPC server.
      With --server, also sync events/status to fswatch-server and apply signed central policies.

  fswatch-agent ui [--state-dir ./data] [--db ./data/activity.db] [--bind 127.0.0.1:8787] [--tls-cert ...] [--tls-key ...] [--tls-client-ca ...]
      Run the web control plane HTTP/HTTPS server connected to the service over local IPC.

  fswatch-agent status [--state-dir ./data] [--ipc <addr>]
      Query live agent health, queue metrics, and active SQLite configuration revision.

  fswatch-agent diagnostics [--state-dir ./data] [--ipc <addr>]
      Query detailed collector diagnostics and dynamic OS platform capabilities.

  fswatch-agent admin bootstrap --username <name> [--password <pass> | FSWATCH_BOOTSTRAP_PASSWORD] [--db ./data/activity.db]
      Create the initial Administrator account (no default credentials).

  fswatch-agent config export [--db ./data/activity.db] [--file backup.yml]
  fswatch-agent config import --file backup.yml [--db ./data/activity.db]
      Optional YAML backup export/import (runtime truth remains SQLite).`)
}
