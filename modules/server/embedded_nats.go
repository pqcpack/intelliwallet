package server

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
)

// StartEmbeddedNATS runs an in-process NATS server with JetStream for single-node deployments.
// It must listen on a loopback or private interface: agents and browsers never connect to NATS.
func StartEmbeddedNATS(listen, storeDir string) (*natsserver.Server, string, error) {
	host, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, "", err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, "", err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !(ip.IsLoopback() || ip.IsPrivate())) {
		return nil, "", fmt.Errorf("embedded NATS must bind to a loopback or private address, got %q", host)
	}
	ns, err := natsserver.NewServer(&natsserver.Options{
		Host: host, Port: port, JetStream: true, StoreDir: storeDir, NoSigs: true, NoLog: true,
	})
	if err != nil {
		return nil, "", err
	}
	ns.Start()
	if !ns.ReadyForConnections(15 * time.Second) {
		ns.Shutdown()
		return nil, "", errors.New("embedded NATS did not become ready")
	}
	return ns, ns.ClientURL(), nil
}
