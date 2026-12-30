package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type ateClientOptions struct {
	addr, serverName  string
	caFile            string // empty uses the system roots
	certFile, keyFile string
	tokenFile, token  string
	previewAllowed    bool
}

// dialATE connects to the ATE control API over TLS. gRPC connects on the first
// call, but the files must be valid now.
func dialATE(opts ateClientOptions) (*grpc.ClientConn, error) {
	if opts.addr == "" {
		return nil, errors.New("--ate-api-addr is required")
	}
	if (opts.certFile == "") != (opts.keyFile == "") {
		return nil, errors.New("--ate-api-tls-cert and --ate-api-tls-key require each other")
	}
	if opts.tokenFile != "" && opts.token != "" {
		return nil, errors.New("set only one of --ate-api-token-file and --ate-api-token-env")
	}
	files := &clientTLSFiles{name: "ATE", opts: opts}
	config, err := files.load()
	if err != nil {
		return nil, err
	}
	return grpc.NewClient(opts.addr,
		grpc.WithTransportCredentials(reloadingClientTLS{credentials.NewTLS(config), files}),
		grpc.WithPerRPCCredentials(ateCredentials{opts}))
}

// ateCredentials authenticates the adapter. It never forwards the credential
// of a mesh caller to ATE.
type ateCredentials struct{ opts ateClientOptions }

func (ateCredentials) RequireTransportSecurity() bool { return true }

// GetRequestMetadata reads the projected token on every call, so its rotation
// needs no restart.
func (c ateCredentials) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	headers := make(map[string]string)
	if c.opts.previewAllowed {
		headers["ate-preview-allowed"] = "true"
	}
	token := c.opts.token
	if c.opts.tokenFile != "" {
		var err error
		if token, err = readTokenFile(c.opts.tokenFile); err != nil {
			return nil, err
		}
	}
	if token != "" {
		headers["authorization"] = "Bearer " + token
	}
	return headers, nil
}

func readTokenFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", fmt.Errorf("%s does not hold one bearer token", path)
	}
	return token, nil
}

// clientTLSFiles builds the TLS configuration of a connection to ATE, the meter
// or the compute ingest. It uses only the TLS fields of opts.
type clientTLSFiles struct {
	name       string // the server, for messages
	opts       ateClientOptions
	minVersion uint16 // zero means TLS 1.2
	mu         sync.Mutex
	last       *tls.Config
}

func (f *clientTLSFiles) load() (*tls.Config, error) {
	config := &tls.Config{MinVersion: max(f.minVersion, tls.VersionTLS12), ServerName: f.opts.serverName}
	if f.opts.caFile != "" {
		pem, err := os.ReadFile(f.opts.caFile)
		if err != nil {
			return nil, fmt.Errorf("read the CA bundle of the %s server: %w", f.name, err)
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no CA certificates in the CA bundle of the %s server", f.name)
		}
	}
	if f.opts.certFile != "" {
		cert, err := tls.LoadX509KeyPair(f.opts.certFile, f.opts.keyFile)
		if err != nil {
			return nil, fmt.Errorf("load the %s client certificate: %w", f.name, err)
		}
		config.Certificates = []tls.Certificate{cert}
	}
	f.mu.Lock()
	f.last = config
	f.mu.Unlock()
	return config, nil
}

// current keeps the last valid files, because a rotation can briefly show a
// certificate without its key.
func (f *clientTLSFiles) current() *tls.Config {
	config, err := f.load()
	if err == nil {
		return config
	}
	log.Printf("%s TLS reload failed; keeping the previous files: %v", f.name, err)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last
}

// reloadingClientTLS reads the CA bundle and client certificate again for each
// new connection.
type reloadingClientTLS struct {
	credentials.TransportCredentials
	files *clientTLSFiles
}

func (c reloadingClientTLS) ClientHandshake(ctx context.Context, authority string, conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return credentials.NewTLS(c.files.current()).ClientHandshake(ctx, authority, conn)
}

func (c reloadingClientTLS) Clone() credentials.TransportCredentials {
	return reloadingClientTLS{c.TransportCredentials.Clone(), c.files}
}
