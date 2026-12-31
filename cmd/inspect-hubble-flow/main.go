package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/collector/hubble"
)

const maxInputSize = 1 << 20

func run() error {

	clusterID := flag.String(
		"cluster-id", "", "configured cluster identifier",
	)

	clusterUID := flag.String(
		"cluster-uid", "", "configured cluster UID",
	)

	namespace := flag.String(
		"namespace", "", "authorized network namespace",
	)

	flag.Parse()

	raw, err := io.ReadAll(
		io.LimitReader(os.Stdin, maxInputSize+1),
	)

	if err != nil {
		return err
	}

	if len(raw) > maxInputSize {
		return errors.New("input exceeds size limit")
	}

	response, err := hubble.DecodeResponse(raw)

	if err != nil {
		return err
	}

	envelope, err := hubble.WrapResponse(
		response,
		*clusterID,
		*clusterUID,
		*namespace,
	)

	if err != nil {
		return err
	}

	encoder := json.NewEncoder(os.Stdout)

	encoder.SetIndent("", "  ")

	return encoder.Encode(envelope)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
