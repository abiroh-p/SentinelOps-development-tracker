package asset

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

const maxInventorySize = 1 << 20

func LoadRegistry(
	reader io.Reader,
) (*Registry, error) {

	raw, err := io.ReadAll(
		io.LimitReader(reader, maxInventorySize+1),
	)

	if err != nil {
		return nil, fmt.Errorf(
			"read asset inventory: %w", err,
		)
	}

	if len(raw) > maxInventorySize {
		return nil, fmt.Errorf(
			"asset inventory too large",
		)
	}

	decoder := yaml.NewDecoder(
		bytes.NewReader(raw),
	)

	decoder.KnownFields(true)

	var config InventoryConfig

	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf(
			"decode asset inventory: %w", err,
		)
	}

	var extra any

	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf(
			"expected exactly one YAML document",
		)
	}

	return NewRegistry(config)
}

func LoadFile(
	filename string,
) (*Registry, error) {

	file, err := os.Open(filename)

	if err != nil {
		return nil, fmt.Errorf(
			"open asset inventory: %w", err,
		)
	}

	defer file.Close()

	return LoadRegistry(file)
}
