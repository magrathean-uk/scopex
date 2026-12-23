package server

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func (s *Server) initialiseLog(ctx context.Context) error {
	err := s.log.Update(ctx, func(w store.Writer) error {
		_, err := w.LatestCheckpoint()
		if errors.Is(err, store.ErrNotFound) {
			count, err := w.LeafCount()
			if err != nil {
				return err
			}
			if count != 0 {
				return store.ErrConflict
			}
			_, err = s.publish(w)
			return err
		}
		return err
	})
	if err != nil {
		return err
	}
	return s.log.View(ctx, func(r store.Reader) error {
		checkpoint, err := s.checkedHead(r)
		if err != nil {
			return err
		}
		for i := int64(0); i < checkpoint.Head.Size; i++ {
			raw, err := r.Leaf(i)
			if err != nil {
				return err
			}
			entry, err := tlog.DecodeEntry(raw)
			if err != nil {
				return err
			}
			if entry.Type != tlog.OrgRegister {
				continue
			}
			proof, err := tlog.ProveInclusion(r, checkpoint.Head.Size, i)
			if err != nil {
				return err
			}
			if err := tlog.VerifyInclusion(checkpoint.Head, entry, proof); err != nil {
				return err
			}
			for _, domain := range entry.Domains {
				if _, exists := s.domains[domain]; exists {
					return store.ErrConflict
				}
				s.domains[domain] = store.Record{Index: i, Entry: entry}
			}
		}
		return nil
	})
}

func (s *Server) checkedHead(r store.Reader) (store.Checkpoint, error) {
	cp, err := r.LatestCheckpoint()
	if err != nil {
		return cp, err
	}
	head, err := tlog.VerifyCheckpoint(cp.Signed, s.cfg.LogOrigin, s.verifier)
	if err != nil {
		return cp, err
	}
	n, err := r.LeafCount()
	if err != nil {
		return cp, err
	}
	root, err := tlog.Root(r, n)
	if err != nil {
		return cp, err
	}
	if head.Size != n || head.Root != root {
		return cp, store.ErrConflict
	}
	return cp, nil
}

// publish runs inside the same write transaction as the new public leaf.
func (s *Server) publish(w store.Writer) (store.Checkpoint, error) {
	var cp store.Checkpoint
	now := s.now()
	old, err := w.LatestCheckpoint()
	if err == nil && now.Before(old.Head.Time) {
		now = old.Head.Time
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return cp, err
	}
	cp.Head, cp.Signed, err = tlog.NewCheckpoint(w, s.cfg.LogOrigin, s.signer, now)
	if err != nil {
		return cp, err
	}
	err = w.SaveCheckpoint(cp.Signed, tlog.Extras{})
	return cp, err
}

type checkpointResponse struct {
	Size         int64       `json:"size"`
	Checkpoint   string      `json:"checkpoint"`
	LogPublicKey string      `json:"log_public_key"`
	Extras       tlog.Extras `json:"extras"`
}

func (s *Server) sendCheckpoint(w http.ResponseWriter, cp store.Checkpoint) {
	w.Header().Set("Cache-Control", "public, max-age=15")
	writeJSON(w, http.StatusOK, checkpointResponse{cp.Head.Size, string(cp.Signed), s.verifier, cp.Extras})
}

func (s *Server) latestCheckpoint(w http.ResponseWriter, r *http.Request) {
	var cp store.Checkpoint
	err := s.log.View(r.Context(), func(reader store.Reader) error {
		var err error
		cp, err = reader.LatestCheckpoint()
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	s.sendCheckpoint(w, cp)
}

func (s *Server) checkpointBySize(w http.ResponseWriter, r *http.Request) {
	size, err := index(r.PathValue("size"))
	if err != nil {
		failed(w, r, err)
		return
	}
	var cp store.Checkpoint
	err = s.log.View(r.Context(), func(reader store.Reader) error {
		var err error
		cp, err = reader.Checkpoint(size)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	s.sendCheckpoint(w, cp)
}

func (s *Server) logEntry(w http.ResponseWriter, r *http.Request) {
	i, err := index(r.PathValue("index"))
	if err != nil {
		failed(w, r, err)
		return
	}
	var leaf []byte
	err = s.log.View(r.Context(), func(reader store.Reader) error {
		checkpoint, err := reader.LatestCheckpoint()
		if err != nil {
			return err
		}
		if i >= checkpoint.Head.Size {
			return store.ErrNotFound
		}
		leaf, err = reader.Leaf(i)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=86400, immutable")
	writeRaw(w, http.StatusOK, leaf)
}

func (s *Server) inclusionProof(w http.ResponseWriter, r *http.Request) {
	q, err := query(r, "size", "index")
	size, sizeErr := index(q.Get("size"))
	i, iErr := index(q.Get("index"))
	if err != nil || sizeErr != nil || iErr != nil || i >= size {
		failed(w, r, errInvalid)
		return
	}
	var proof tlog.InclusionProof
	err = s.log.View(r.Context(), func(reader store.Reader) error {
		if _, err := reader.Checkpoint(size); err != nil {
			return err
		}
		var err error
		proof, err = tlog.ProveInclusion(reader, size, i)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=86400, immutable")
	if proof.Hashes == nil {
		proof.Hashes = []tlog.Hash{}
	}
	writeJSON(w, http.StatusOK, proof)
}

func (s *Server) consistencyProof(w http.ResponseWriter, r *http.Request) {
	q, err := query(r, "from", "to")
	from, fErr := index(q.Get("from"))
	to, tErr := index(q.Get("to"))
	if err != nil || fErr != nil || tErr != nil || from > to {
		failed(w, r, errInvalid)
		return
	}
	var proof tlog.ConsistencyProof
	err = s.log.View(r.Context(), func(reader store.Reader) error {
		for _, n := range []int64{from, to} {
			if _, err := reader.Checkpoint(n); err != nil {
				return err
			}
		}
		var err error
		proof, err = tlog.ProveConsistency(reader, from, to)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=86400, immutable")
	if proof.Hashes == nil {
		proof.Hashes = []tlog.Hash{}
	}
	writeJSON(w, http.StatusOK, proof)
}

type publicEntry struct {
	Index int64          `json:"index"`
	Entry jsontext.Value `json:"entry"`
}

func (s *Server) orgFeed(w http.ResponseWriter, r *http.Request) {
	q, err := query(r, "cursor", "limit")
	org := r.PathValue("org")
	cursor, limit, pageErr := pageNumbers(q.Get("cursor"), q.Get("limit"))
	if err != nil || pageErr != nil || !grant.ValidID(org) {
		failed(w, r, errInvalid)
		return
	}
	entries := make([]publicEntry, 0, limit)
	var size int64
	err = s.log.View(r.Context(), func(reader store.Reader) error {
		registered, err := reader.Organisation(org)
		if err != nil {
			return err
		}
		cp, err := reader.LatestCheckpoint()
		if err != nil {
			return err
		}
		size = cp.Head.Size
		if registered.Index >= size {
			return store.ErrNotFound
		}
		if cursor > size {
			return errInvalid
		}
		cursor = max(cursor, registered.Index)
		// The cursor walks positions in the public log, including positions
		// belonging to other organisations, with a fixed read budget per page.
		end := min(size, cursor+512)
		for cursor < end && len(entries) < int(limit) {
			raw, err := reader.Leaf(cursor)
			if err != nil {
				return err
			}
			entry, err := tlog.DecodeEntry(raw)
			if err != nil {
				return err
			}
			if entry.OrgID == org {
				entries = append(entries, publicEntry{cursor, jsontext.Value(raw)})
			}
			cursor++
		}
		return nil
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=15")
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries, "next_cursor": cursor, "has_more": cursor < size, "tree_size": size,
	})
}

func pageNumbers(cursorValue, limitValue string) (int64, int64, error) {
	if cursorValue == "" {
		cursorValue = "0"
	}
	if limitValue == "" {
		limitValue = "50"
	}
	cursor, err := index(cursorValue)
	limit, limitErr := index(limitValue)
	if err != nil || limitErr != nil || limit < 1 || limit > 100 {
		return 0, 0, errInvalid
	}
	return cursor, limit, nil
}

func (s *Server) orgByDomain(w http.ResponseWriter, r *http.Request) {
	domain, _, err := grant.NormalizeDomain(r.PathValue("domain"))
	if err != nil {
		failed(w, r, errInvalid)
		return
	}
	s.domainsMu.RLock()
	record, ok := s.domains[domain]
	s.domainsMu.RUnlock()
	if !ok {
		failed(w, r, store.ErrNotFound)
		return
	}
	raw, err := record.Entry.Canonical()
	if err != nil {
		failed(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=30")
	writeJSON(w, http.StatusOK, publicEntry{record.Index, jsontext.Value(raw)})
}

type snapshotRevocations struct{ store.Reader }

func (snapshot snapshotRevocations) GrantRevokedAt(_ context.Context, orgID string, digest canon.Digest) (time.Time, error) {
	issued, err := snapshot.GrantByDigest(orgID, digest)
	if err != nil || issued.Revocation == nil {
		return time.Time{}, err
	}
	return issued.Revocation.Entry.RevokedAt, nil
}

func (snapshot snapshotRevocations) KeyRevokedAt(_ context.Context, orgID, keyID string) (time.Time, error) {
	key, err := snapshot.Key(orgID, keyID)
	if err != nil || key.Revocation == nil {
		return time.Time{}, err
	}
	return key.Revocation.Entry.RevokedAt, nil
}

type timeValue = time.Time

func (s *Server) liveStatus(w http.ResponseWriter, r *http.Request, read func(snapshotRevocations) (timeValue, error)) {
	var revoked time.Time
	err := s.log.View(r.Context(), func(reader store.Reader) error {
		var err error
		revoked, err = read(snapshotRevocations{reader})
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	var at *time.Time
	if !revoked.IsZero() {
		at = &revoked
	}
	w.Header().Set("Cache-Control", "public, max-age=0, must-revalidate")
	writeJSON(w, http.StatusOK, map[string]*time.Time{"revoked_at": at})
}

func (s *Server) logRoutes() {
	s.mux.HandleFunc("GET /v1/log/checkpoints/latest", s.latestCheckpoint)
	s.mux.HandleFunc("GET /v1/log/checkpoints/{size}", s.checkpointBySize)
	s.mux.HandleFunc("GET /v1/log/checkpoints/{size}/anchoring", s.checkpointAnchoring)
	s.mux.HandleFunc("GET /v1/log/entries/{index}", s.logEntry)
	s.mux.HandleFunc("GET /v1/log/proofs/inclusion", s.inclusionProof)
	s.mux.HandleFunc("GET /v1/log/proofs/consistency", s.consistencyProof)
	s.mux.HandleFunc("GET /v1/log/orgs/{org}/entries", s.orgFeed)
	s.mux.HandleFunc("GET /v1/log/orgs/{org}/grants/{digest}/revocation", s.grantRevocation)
	s.mux.HandleFunc("GET /v1/log/orgs/{org}/keys/{key}/revocation", s.keyRevocation)
	s.mux.HandleFunc("POST /v1/revocation-status", s.revocationStatus)
	s.mux.HandleFunc("GET /v1/orgs/{domain}", s.orgByDomain)
}
