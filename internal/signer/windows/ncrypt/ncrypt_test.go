// Copyright 2026 Google LLC.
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
	"crypto"
	"crypto/rsa"
	"testing"

	"golang.org/x/sys/windows"
)

func TestAlgID(t *testing.T) {
	tests := []struct {
		name    string
		hash    crypto.Hash
		wantAlg string
		wantOK  bool
	}{
		{
			name:    "sha256",
			hash:    crypto.SHA256,
			wantAlg: "SHA256",
			wantOK:  true,
		},
		{
			name:    "sha384",
			hash:    crypto.SHA384,
			wantAlg: "SHA384",
			wantOK:  true,
		},
		{
			name:    "sha512",
			hash:    crypto.SHA512,
			wantAlg: "SHA512",
			wantOK:  true,
		},
		{
			name:   "unsupported_md5",
			hash:   crypto.MD5,
			wantOK: false,
		},
		{
			name:   "unsupported_sha1",
			hash:   crypto.SHA1,
			wantOK: false,
		},
		{
			name:   "unsupported_zero",
			hash:   crypto.Hash(0),
			wantOK: false,
		},
		{
			name:   "unsupported_unknown",
			hash:   crypto.Hash(99),
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotPtr, gotOK := algID(tc.hash)
			if gotOK != tc.wantOK {
				t.Fatalf("algID(%v) ok = %v, want %v", tc.hash, gotOK, tc.wantOK)
			}
			if !tc.wantOK {
				if gotPtr != nil {
					t.Errorf("algID(%v) ptr = %v, want nil", tc.hash, gotPtr)
				}
				return
			}
			if gotPtr == nil {
				t.Fatalf("algID(%v) ptr = nil, want non-nil", tc.hash)
			}
			if gotAlg := windows.UTF16PtrToString(gotPtr); gotAlg != tc.wantAlg {
				t.Errorf("algID(%v) = %q, want %q", tc.hash, gotAlg, tc.wantAlg)
			}
		})
	}
}

func TestRSAPadding(t *testing.T) {
	t.Run("pkcs1_supported_hashes", func(t *testing.T) {
		tests := []struct {
			name    string
			hash    crypto.Hash
			wantAlg string
		}{
			{name: "sha256", hash: crypto.SHA256, wantAlg: "SHA256"},
			{name: "sha384", hash: crypto.SHA384, wantAlg: "SHA384"},
			{name: "sha512", hash: crypto.SHA512, wantAlg: "SHA512"},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				flags := nCryptSilentFlag
				ptr, err := rsaPadding(tc.hash, &flags)
				if err != nil {
					t.Fatalf("rsaPadding(%v) unexpected error: %v", tc.hash, err)
				}
				wantFlags := nCryptSilentFlag | bcryptPadPKCS1
				if flags != wantFlags {
					t.Errorf("rsaPadding(%v) flags = %#x, want %#x", tc.hash, flags, wantFlags)
				}
				info := (*pkcs1PaddingInfo)(ptr)
				if gotAlg := windows.UTF16PtrToString(info.algID); gotAlg != tc.wantAlg {
					t.Errorf("rsaPadding(%v) algID = %q, want %q", tc.hash, gotAlg, tc.wantAlg)
				}
			})
		}
	})

	t.Run("pss_supported_hashes", func(t *testing.T) {
		tests := []struct {
			name     string
			opts     *rsa.PSSOptions
			wantAlg  string
			wantSalt uint32
		}{
			{
				name:     "sha256_equals_hash",
				opts:     &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash},
				wantAlg:  "SHA256",
				wantSalt: 32,
			},
			{
				name:     "sha384_equals_hash",
				opts:     &rsa.PSSOptions{Hash: crypto.SHA384, SaltLength: rsa.PSSSaltLengthEqualsHash},
				wantAlg:  "SHA384",
				wantSalt: 48,
			},
			{
				name:     "sha512_equals_hash",
				opts:     &rsa.PSSOptions{Hash: crypto.SHA512, SaltLength: rsa.PSSSaltLengthEqualsHash},
				wantAlg:  "SHA512",
				wantSalt: 64,
			},
			{
				name:     "sha256_explicit_salt",
				opts:     &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 20},
				wantAlg:  "SHA256",
				wantSalt: 20,
			},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				flags := nCryptSilentFlag
				ptr, err := rsaPadding(tc.opts, &flags)
				if err != nil {
					t.Fatalf("rsaPadding(%+v) unexpected error: %v", tc.opts, err)
				}
				wantFlags := nCryptSilentFlag | bcryptPadPSS
				if flags != wantFlags {
					t.Errorf("rsaPadding(%+v) flags = %#x, want %#x", tc.opts, flags, wantFlags)
				}
				info := (*pssPaddingInfo)(ptr)
				if gotAlg := windows.UTF16PtrToString(info.algID); gotAlg != tc.wantAlg {
					t.Errorf("rsaPadding(%+v) algID = %q, want %q", tc.opts, gotAlg, tc.wantAlg)
				}
				if info.saltLength != tc.wantSalt {
					t.Errorf("rsaPadding(%+v) saltLength = %d, want %d", tc.opts, info.saltLength, tc.wantSalt)
				}
			})
		}
	})

	t.Run("errors", func(t *testing.T) {
		var nilPSS *rsa.PSSOptions
		tests := []struct {
			name string
			opts crypto.SignerOpts
		}{
			{name: "nil_opts", opts: nil},
			{name: "typed_nil_pss_opts", opts: nilPSS},
			{name: "pkcs1_unsupported_sha1", opts: crypto.SHA1},
			{name: "pkcs1_unsupported_md5", opts: crypto.MD5},
			{name: "pss_unsupported_sha1", opts: &rsa.PSSOptions{Hash: crypto.SHA1, SaltLength: rsa.PSSSaltLengthEqualsHash}},
			{name: "pss_salt_length_auto", opts: &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthAuto}},
			{name: "pss_negative_salt_length", opts: &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: -2}},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				flags := nCryptSilentFlag
				ptr, err := rsaPadding(tc.opts, &flags)
				if err == nil {
					t.Fatalf("rsaPadding(%v) error = nil, want non-nil", tc.opts)
				}
				if ptr != nil {
					t.Errorf("rsaPadding(%v) ptr = %v, want nil", tc.opts, ptr)
				}
				if flags != nCryptSilentFlag {
					t.Errorf("rsaPadding(%v) mutated flags to %#x, want %#x", tc.opts, flags, nCryptSilentFlag)
				}
			})
		}
	})
}
