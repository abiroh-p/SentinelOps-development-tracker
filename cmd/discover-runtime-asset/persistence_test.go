package main

import "testing"

func TestAssetDatabaseConfiguration(t *testing.T) {

	tests := []struct {
		name  string
		url   string
		valid bool
	}{
		{
			name:  "authorized local database",
			url:   "postgresql://sentinelops:example@127.0.0.1:5432/sentinelops?sslmode=disable",
			valid: true,
		},
		{
			name:  "remote database rejected",
			url:   "postgresql://sentinelops:example@example.com:5432/sentinelops?sslmode=disable",
			valid: false,
		},
		{
			name:  "incorrect database rejected",
			url:   "postgresql://sentinelops:example@127.0.0.1:5432/other?sslmode=disable",
			valid: false,
		},
		{
			name:  "incorrect port rejected",
			url:   "postgresql://sentinelops:example@127.0.0.1:5433/sentinelops?sslmode=disable",
			valid: false,
		},
		{
			name:  "missing credentials rejected",
			url:   "postgresql://127.0.0.1:5432/sentinelops?sslmode=disable",
			valid: false,
		},
		{
			name:  "unexpected connection options rejected",
			url:   "postgresql://sentinelops:example@127.0.0.1:5432/sentinelops?sslmode=disable&host=example.com",
			valid: false,
		},
		{
			name:  "empty configuration rejected",
			url:   "",
			valid: false,
		},
	}

	for _, tt := range tests {

		t.Run(tt.name, func(t *testing.T) {

			_, err := parseAssetDatabaseURL(tt.url)

			if tt.valid && err != nil {
				t.Fatal(err)
			}

			if !tt.valid && err == nil {
				t.Fatal("unexpected database configuration acceptance")
			}
		})
	}
}
