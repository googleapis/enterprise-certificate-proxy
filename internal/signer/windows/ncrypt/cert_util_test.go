// Copyright 2022 Google LLC.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build windows
// +build windows

package ncrypt

import (
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestCredProviderNotSupported(t *testing.T) {
	_, err := Cred("issuer", "store", "unsupported_provider")
	if err == nil {
		t.Fatalf("Cred() error = nil, want non-nil")
	}
	want := "provider must be local_machine or current_user"
	if err.Error() != want {
		t.Errorf("Cred() error = %q, want %q", err.Error(), want)
	}
}

type fakeCertEntry struct {
	ctx      *windows.CertContext
	cert     *x509.Certificate
	keyUsage uint16
	parseErr error
	chain    []*x509.Certificate
	chainErr error
}

type fakeCertStore struct {
	t          *testing.T
	entries    []fakeCertEntry
	byCtx      map[*windows.CertContext]fakeCertEntry
	refs       map[*windows.CertContext]int
	nextIdx    int
	findErrAt  int
	findErr    error
	chainCalls map[*windows.CertContext]int
}

func newFakeCertStore(t *testing.T, entries []fakeCertEntry, findErrAt int, findErr error) *fakeCertStore {
	t.Helper()
	byCtx := make(map[*windows.CertContext]fakeCertEntry, len(entries))
	refs := make(map[*windows.CertContext]int, len(entries))
	for i := range entries {
		if entries[i].ctx == nil {
			entries[i].ctx = &windows.CertContext{Length: uint32(i + 1)}
		}
		if entries[i].chain == nil && entries[i].cert != nil {
			entries[i].chain = []*x509.Certificate{entries[i].cert}
		}
		byCtx[entries[i].ctx] = entries[i]
		refs[entries[i].ctx] = 0
	}
	return &fakeCertStore{
		t:          t,
		entries:    entries,
		byCtx:      byCtx,
		refs:       refs,
		findErrAt:  findErrAt,
		findErr:    findErr,
		chainCalls: make(map[*windows.CertContext]int),
	}
}

func (f *fakeCertStore) ops(now time.Time) certStoreOps {
	return certStoreOps{
		findNext: func(prev *windows.CertContext) (*windows.CertContext, error) {
			if prev != nil {
				if f.refs[prev] <= 0 {
					f.t.Errorf("findNext() freed context with refcount %d", f.refs[prev])
				}
				f.refs[prev]--
			}
			if f.findErr != nil && f.nextIdx == f.findErrAt {
				return nil, f.findErr
			}
			if f.nextIdx >= len(f.entries) {
				return nil, nil
			}
			ctx := f.entries[f.nextIdx].ctx
			f.nextIdx++
			f.refs[ctx]++
			return ctx, nil
		},
		keyUsage: func(ctx *windows.CertContext) uint16 {
			if f.refs[ctx] <= 0 {
				f.t.Errorf("keyUsage() used context with refcount %d", f.refs[ctx])
			}
			return f.byCtx[ctx].keyUsage
		},
		parseX509: func(ctx *windows.CertContext) (*x509.Certificate, error) {
			if f.refs[ctx] <= 0 {
				f.t.Errorf("parseX509() used context with refcount %d", f.refs[ctx])
			}
			entry := f.byCtx[ctx]
			return entry.cert, entry.parseErr
		},
		findChain: func(ctx *windows.CertContext) ([]*x509.Certificate, error) {
			if f.refs[ctx] <= 0 {
				f.t.Errorf("findChain() used context with refcount %d", f.refs[ctx])
			}
			f.chainCalls[ctx]++
			entry := f.byCtx[ctx]
			return entry.chain, entry.chainErr
		},
		duplicate: func(ctx *windows.CertContext) *windows.CertContext {
			if f.refs[ctx] <= 0 {
				f.t.Errorf("duplicate() used context with refcount %d", f.refs[ctx])
			}
			f.refs[ctx]++
			return ctx
		},
		free: func(ctx *windows.CertContext) error {
			if f.refs[ctx] <= 0 {
				f.t.Errorf("free() freed context with refcount %d", f.refs[ctx])
			}
			f.refs[ctx]--
			return nil
		},
		now: func() time.Time {
			return now
		},
	}
}

func (f *fakeCertStore) assertRefCounts(wantAlive *windows.CertContext) {
	f.t.Helper()
	for i, entry := range f.entries {
		want := 0
		if entry.ctx == wantAlive {
			want = 1
		}
		if got := f.refs[entry.ctx]; got != want {
			f.t.Errorf("entry[%d] refcount = %d, want %d", i, got, want)
		}
	}
}

func makeCert(serial int64, notBefore, notAfter time.Time) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
}

func TestSelectBestCert(t *testing.T) {
	now := time.Date(2026, time.June, 15, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name       string
		entries    []fakeCertEntry
		findErrAt  int
		findErr    error
		wantSerial int64
		wantErr    bool
	}{
		{
			name:      "empty_store",
			entries:   nil,
			findErrAt: -1,
			wantErr:   true,
		},
		{
			name: "all_expired",
			entries: []fakeCertEntry{
				{
					cert:     makeCert(1, now.Add(-48*time.Hour), now.Add(-24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
				{
					cert:     makeCert(2, now.Add(-10*time.Hour), now.Add(-time.Second)),
					keyUsage: signatureKeyUsage,
				},
			},
			findErrAt: -1,
			wantErr:   true,
		},
		{
			name: "all_not_yet_valid",
			entries: []fakeCertEntry{
				{
					cert:     makeCert(1, now.Add(time.Second), now.Add(24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
			},
			findErrAt: -1,
			wantErr:   true,
		},
		{
			name: "skips_expired_and_selects_valid",
			entries: []fakeCertEntry{
				{
					cert:     makeCert(1, now.Add(-90*24*time.Hour), now.Add(-time.Hour)),
					keyUsage: signatureKeyUsage,
				},
				{
					cert:     makeCert(2, now.Add(-24*time.Hour), now.Add(60*24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
			},
			findErrAt:  -1,
			wantSerial: 2,
		},
		{
			name: "prefers_latest_not_after",
			entries: []fakeCertEntry{
				{
					cert:     makeCert(1, now.Add(-30*24*time.Hour), now.Add(30*24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
				{
					cert:     makeCert(2, now.Add(-10*24*time.Hour), now.Add(90*24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
				{
					cert:     makeCert(3, now.Add(-20*24*time.Hour), now.Add(60*24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
			},
			findErrAt:  -1,
			wantSerial: 2,
		},
		{
			name: "ignores_not_yet_valid_with_later_not_after",
			entries: []fakeCertEntry{
				{
					cert:     makeCert(1, now.Add(-24*time.Hour), now.Add(30*24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
				{
					cert:     makeCert(2, now.Add(7*24*time.Hour), now.Add(97*24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
			},
			findErrAt:  -1,
			wantSerial: 1,
		},
		{
			name: "tie_breaks_equal_not_after_by_latest_not_before",
			entries: []fakeCertEntry{
				{
					cert:     makeCert(1, now.Add(-30*24*time.Hour), now.Add(60*24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
				{
					cert:     makeCert(2, now.Add(-5*24*time.Hour), now.Add(60*24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
			},
			findErrAt:  -1,
			wantSerial: 2,
		},
		{
			name: "accepts_exact_not_before_boundary",
			entries: []fakeCertEntry{
				{
					cert:     makeCert(1, now, now.Add(time.Hour)),
					keyUsage: signatureKeyUsage,
				},
			},
			findErrAt:  -1,
			wantSerial: 1,
		},
		{
			name: "accepts_exact_not_after_boundary",
			entries: []fakeCertEntry{
				{
					cert:     makeCert(1, now.Add(-time.Hour), now),
					keyUsage: signatureKeyUsage,
				},
			},
			findErrAt:  -1,
			wantSerial: 1,
		},
		{
			name: "keeps_earlier_valid_cert_when_newer_chain_fails",
			entries: []fakeCertEntry{
				{
					cert:     makeCert(1, now.Add(-24*time.Hour), now.Add(30*24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
				{
					cert:     makeCert(2, now.Add(-24*time.Hour), now.Add(90*24*time.Hour)),
					keyUsage: signatureKeyUsage,
					chainErr: errors.New("chain build failed"),
				},
			},
			findErrAt:  -1,
			wantSerial: 1,
		},
		{
			name: "skips_missing_key_usage_and_parse_error",
			entries: []fakeCertEntry{
				{
					cert:     makeCert(1, now.Add(-24*time.Hour), now.Add(90*24*time.Hour)),
					keyUsage: 0,
				},
				{
					parseErr: errors.New("bad der"),
					keyUsage: signatureKeyUsage,
				},
				{
					cert:     makeCert(3, now.Add(-24*time.Hour), now.Add(30*24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
			},
			findErrAt:  -1,
			wantSerial: 3,
		},
		{
			name: "frees_best_context_on_find_error",
			entries: []fakeCertEntry{
				{
					cert:     makeCert(1, now.Add(-24*time.Hour), now.Add(30*24*time.Hour)),
					keyUsage: signatureKeyUsage,
				},
			},
			findErrAt: 1,
			findErr:   errors.New("store enumeration error"),
			wantErr:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newFakeCertStore(t, tc.entries, tc.findErrAt, tc.findErr)
			gotCert, gotCtx, gotChain, err := selectBestCert(store.ops(now))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("selectBestCert() error = nil, want non-nil")
				}
				if gotCert != nil || gotCtx != nil || gotChain != nil {
					t.Errorf("selectBestCert() returned non-nil values on error: cert=%v ctx=%v chain=%v", gotCert, gotCtx, gotChain)
				}
				store.assertRefCounts(nil)
				return
			}
			if err != nil {
				t.Fatalf("selectBestCert() unexpected error: %v", err)
			}
			if gotCert == nil || gotCert.SerialNumber.Int64() != tc.wantSerial {
				t.Fatalf("selectBestCert() serial = %v, want %d", gotCert, tc.wantSerial)
			}
			if len(gotChain) != 1 || gotChain[0] != gotCert {
				t.Errorf("selectBestCert() chain = %v, want [%v]", gotChain, gotCert)
			}
			store.assertRefCounts(gotCtx)
		})
	}
}
