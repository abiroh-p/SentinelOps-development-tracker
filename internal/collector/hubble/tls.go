package hubble

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
)

func NewRelayTLSConfig(
	caFile string,
	certFile string,
	keyFile string,
	serverName string,
) (*tls.Config, error) {

	if caFile == "" ||
		certFile == "" ||
		keyFile == "" ||
		strings.TrimSpace(serverName) == "" {

		return nil, errors.New(
			"explicit CA, client certificate, key and server name required",
		)
	}

	caPEM, err := os.ReadFile(caFile)

	if err != nil {
		return nil, fmt.Errorf(
			"read trusted CA: %w", err,
		)
	}

	roots := x509.NewCertPool()

	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New(
			"invalid trusted CA certificate",
		)
	}

	certificate, err := tls.LoadX509KeyPair(
		certFile,
		keyFile,
	)

	if err != nil {
		return nil, fmt.Errorf(
			"load collector certificate: %w", err,
		)
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      roots,
		Certificates: []tls.Certificate{certificate},
		ServerName:   serverName,
	}, nil
}
