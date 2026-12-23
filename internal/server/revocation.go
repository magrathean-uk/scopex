package server

import (
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// maxRevocationQuery bounds the anonymous status request body.
const maxRevocationQuery = 16 << 10

// revocationStatus answers POST /v1/revocation-status with the signed status
// the core defines: proved revocation leaves and a signed absence statement
// under a fresh checkpoint consistent with the caller's tree size.
func (s *Server) revocationStatus(w http.ResponseWriter, r *http.Request) {
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" {
		problem(w, r, http.StatusUnsupportedMediaType, "expected_json")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRevocationQuery+1))
	if err != nil || len(raw) > maxRevocationQuery {
		failed(w, r, errInvalid)
		return
	}
	q, err := verify.DecodeRevocationQuery(raw)
	if err != nil {
		failed(w, r, errInvalid)
		return
	}
	s.signedStatus(w, r, q)
}

// grantRevocation serves the signed status for one grant and its signers when
// the caller names its tree size (?from=N). Without it the legacy unsigned
// answer is kept for older scopex-mcp builds; verifiers treat it as
// revocation_unverified.
func (s *Server) grantRevocation(w http.ResponseWriter, r *http.Request) {
	org := r.PathValue("org")
	digest, ok := pathDigest(r.PathValue("digest"))
	q, err := query(r, "from")
	if !ok || err != nil || !grant.ValidID(org) {
		failed(w, r, errInvalid)
		return
	}
	if q.Has("from") {
		s.statusForGrant(w, r, org, digest, q.Get("from"), "")
		return
	}
	s.liveStatus(w, r, func(reader snapshotRevocations) (timeValue, error) {
		return reader.GrantRevokedAt(r.Context(), org, digest)
	})
}

// keyRevocation serves the signed status for a key in the context of a grant it
// signed (?from=N&grant=<digest>), or the legacy unsigned answer.
func (s *Server) keyRevocation(w http.ResponseWriter, r *http.Request) {
	org, key := r.PathValue("org"), r.PathValue("key")
	q, err := query(r, "from", "grant")
	if err != nil || !grant.ValidID(org) || !grant.ValidID(key) || q.Has("from") != q.Has("grant") {
		failed(w, r, errInvalid)
		return
	}
	if q.Has("from") {
		digest, ok := pathDigest(q.Get("grant"))
		if !ok {
			failed(w, r, errInvalid)
			return
		}
		s.statusForGrant(w, r, org, digest, q.Get("from"), key)
		return
	}
	s.liveStatus(w, r, func(reader snapshotRevocations) (timeValue, error) {
		return reader.KeyRevokedAt(r.Context(), org, key)
	})
}

func pathDigest(raw string) (canon.Digest, bool) {
	digest, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || len(digest) != len(canon.Digest{}) || encodeURL(digest) != raw {
		return canon.Digest{}, false
	}
	return canon.Digest(digest), true
}

func (s *Server) statusForGrant(w http.ResponseWriter, r *http.Request, org string, digest canon.Digest, fromValue, key string) {
	from, err := index(fromValue)
	if err != nil {
		failed(w, r, errInvalid)
		return
	}
	var signers []string
	err = s.log.View(r.Context(), func(view store.Reader) error {
		issued, err := view.GrantByDigest(org, digest)
		if err != nil {
			return err
		}
		signers = issued.Entry.SignerKeyIDs
		return nil
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	if key != "" {
		found := false
		for _, id := range signers {
			found = found || id == key
		}
		if !found {
			failed(w, r, store.ErrNotFound)
			return
		}
	}
	s.signedStatus(w, r, verify.RevocationQuery{V: verify.RevocationStatusVersion, OrgID: org,
		GrantDigest: digest, SignerKeyIDs: signers, From: from})
}

func (s *Server) signedStatus(w http.ResponseWriter, r *http.Request, q verify.RevocationQuery) {
	var status verify.RevocationStatus
	err := s.log.View(r.Context(), func(view store.Reader) error {
		var err error
		status, err = evidence.Status(view, q, s.signer, s.now())
		return err
	})
	if errors.Is(err, evidence.ErrRevocationQuery) {
		// Mismatched signers, a tree size before the issuance leaf or beyond
		// the head: the query does not describe a logged grant.
		err = errInvalid
	}
	if err != nil {
		failed(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, status)
}
