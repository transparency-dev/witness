// Copyright 2026 The Witness authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package bastion

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/transparency-dev/witness/witness"
)

// Requests via the bastion must be limited like direct requests, not more strictly.
func TestLimitRequestBodyMatchesWitness(t *testing.T) {
	for _, test := range []struct {
		name   string
		size   int64
		wantOK bool
	}{
		{
			name:   "at the witness limit",
			size:   witness.MaxRequestBodyBytes,
			wantOK: true,
		}, {
			name:   "larger than the witness limit",
			size:   witness.MaxRequestBodyBytes + 1,
			wantOK: false,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var readErr error
			h := limitRequestBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, readErr = io.ReadAll(r.Body)
			}))
			req := httptest.NewRequest(http.MethodPost, "/add-checkpoint", bytes.NewReader(make([]byte, test.size)))
			h.ServeHTTP(httptest.NewRecorder(), req)
			if got, want := readErr == nil, test.wantOK; got != want {
				t.Errorf("reading %d bytes: err = %v, want ok = %v", test.size, readErr, want)
			}
		})
	}
}
