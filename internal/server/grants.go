package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

const (
	// maxDraftsPerTesterByOrg is how many open drafts the members of one
	// organisation can make for one tester key.
	maxDraftsPerTesterByOrg = 50
	// maxDraftsPerMember is below that number and below what the testers leave of
	// the organisation's queue, so that one member cannot stop the others.
	maxDraftsPerMember = 40
)

var (
	errRequestKeyReused = refusal{http.StatusConflict, "request_key_reused"}
	errKeyNewer         = refusal{http.StatusConflict, "key_newer_than_draft"}
	errNotPublishable   = refusal{http.StatusBadRequest, "assertion_not_publishable"}
)

type draftRequest struct {
	// RequestKey is the caller's own name for the draft, so that a request whose
	// answer was lost can be sent again.
	RequestKey  string            `json:"request_key,omitempty"`
	OrgID       string            `json:"org_id,omitempty"`
	TesterID    string            `json:"tester_id,omitempty"`
	Targets     []grant.Target    `json:"targets"`
	Exclusions  []grant.Exclusion `json:"exclusions"`
	NotBefore   time.Time         `json:"not_before"`
	NotAfter    time.Time         `json:"not_after"`
	Activities  []grant.Activity  `json:"activities"`
	Constraints grant.Constraints `json:"constraints"`
	Contact     string            `json:"contact"`
	Notes       string            `json:"notes"`
}

func (s *Server) createDraft(w http.ResponseWriter, r *http.Request, a actor) {
	var input draftRequest
	if !readJSON(w, r, &input) {
		return
	}
	body, created, err := s.saveDraft(r, a, input)
	if err != nil {
		failedWithDetail(w, r, err)
		return
	}
	status := http.StatusCreated
	if !created {
		status = http.StatusOK
	}
	writeRaw(w, status, body)
}

// parties returns the organisation and the tester account of a new draft. The
// caller is one of them and names the other.
func (input draftRequest) parties(a actor) (org, tester string, err error) {
	wrong := func(field, reason string) (string, string, error) {
		return "", "", &grant.FieldError{Field: field, Index: -1, Reason: reason}
	}
	if input.RequestKey != "" && (!grant.ValidID(input.RequestKey) || len(input.RequestKey) > 64) {
		return wrong("request_key", "invalid_identifier")
	}
	own, named, ownField, namedField := a.org, input.TesterID, "org_id", "tester_id"
	forbidden := input.OrgID
	if a.tester != "" {
		own, named, ownField, namedField = a.tester, input.OrgID, "tester_id", "org_id"
		forbidden = input.TesterID
	}
	switch {
	case forbidden != "":
		return wrong(ownField, "not_allowed")
	case named == "":
		return wrong(namedField, "required")
	case !grant.ValidID(named):
		return wrong(namedField, "invalid_identifier")
	case a.tester != "":
		return named, own, nil
	}
	return own, named, nil
}

// saveDraft also reports whether it made the draft. It did not if the caller
// sent the same request before.
func (s *Server) saveDraft(r *http.Request, a actor, input draftRequest) (body []byte, created bool, err error) {
	ctx := r.Context()
	org, testerID, err := input.parties(a)
	if err != nil {
		return nil, false, err
	}
	var requestKey, requestDigest any // NULL without a request key
	if input.RequestKey != "" {
		raw, err := canon.Marshal(input)
		if err != nil {
			return nil, false, err
		}
		digest := canon.Sum(raw)
		requestKey, requestDigest = input.RequestKey, digest[:]
	}
	unlock, err := s.lockChange(r, a)
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	tester, err := s.tester(ctx, testerID)
	if err != nil {
		return nil, false, err
	}
	// Testers draft only for organisations that allowed their key. A member who
	// could allow the key can also draft for a tester without that.
	if err := s.testerAllowed(ctx, org, tester.PublicKey); err != nil {
		if a.tester != "" || !errors.Is(err, errForbidden) {
			return nil, false, err
		}
		if err := s.requireSigner(ctx, a); errors.Is(err, errForbidden) {
			return nil, false, errSignerKey
		} else if err != nil {
			return nil, false, err
		}
	}
	if input.RequestKey != "" {
		stored, err := s.requestedDraft(ctx, a, input.RequestKey, requestDigest.([]byte))
		if !errors.Is(err, store.ErrNotFound) {
			return stored, false, err
		}
	}
	var orgDomains []string
	err = s.log.View(ctx, func(reader store.Reader) error {
		organisation, err := reader.Organisation(org)
		orgDomains = organisation.Entry.Domains
		return err
	})
	if err != nil {
		return nil, false, err
	}
	required, err := s.minimumSigners(ctx, org)
	if err != nil {
		return nil, false, err
	}
	g, err := grant.New(grant.Grant{
		LogOrigin: s.cfg.LogOrigin, OrgID: org, OrgDomains: orgDomains, Tester: tester,
		Targets: input.Targets, Exclusions: input.Exclusions, NotBefore: input.NotBefore,
		NotAfter: input.NotAfter, Activities: input.Activities, Constraints: input.Constraints,
		Contact: input.Contact, Notes: input.Notes,
	}, s.now())
	if err != nil {
		return nil, false, err
	}
	body, err = g.Canonical()
	if err != nil {
		return nil, false, err
	}
	a.org = org
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		if err := s.sweepFromRequest(ctx, tx); err != nil {
			return err
		}
		if input.RequestKey != "" {
			// Only an expired draft can still hold the key here.
			if err := deleteDrafts(ctx, tx, `SELECT id FROM server_drafts WHERE creator=? AND request_key=? AND published=0
				AND NOT EXISTS (SELECT 1 FROM grants WHERE grants.id=server_drafts.id)`, a.id(), requestKey); err != nil {
				return err
			}
		}
		if err := s.checkDraftLimits(ctx, tx, a, testerID, tester.PublicKey); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_drafts(id,org,tester,creator,canonical,signers,expires,expires_at,created,request_key,request_digest)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`, g.GrantID, org, testerID, a.id(), body, required, g.NotAfter.Unix(),
			g.NotAfter.Format(timeFormat), s.now().Unix(), requestKey, requestDigest); err != nil {
			return err
		}
		if err := endIdleTime(ctx, tx, `SELECT ?`, testerID); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "grant.draft.create", g.GrantID)
	})
	return body, err == nil, err
}

// requestedDraft returns the draft that the caller made under a request key.
func (s *Server) requestedDraft(ctx context.Context, a actor, key string, digest []byte) ([]byte, error) {
	var body, stored []byte
	now := s.now()
	err := s.state.QueryRowContext(ctx, `SELECT canonical,request_digest FROM server_drafts WHERE creator=? AND request_key=?
		AND (published=1 OR (created>=? AND expires>=?) OR EXISTS (SELECT 1 FROM grants WHERE grants.id=server_drafts.id))`,
		a.id(), key, now.Add(-draftLifetime).Unix(), now.Unix()).Scan(&body, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err == nil && !bytes.Equal(stored, digest) {
		return nil, errRequestKeyReused
	}
	return body, err
}

// checkDraftLimits counts the open drafts, without the expired ones that no
// sweep has deleted yet. What a tester made counts against the tester and the
// share of all testers, and what a member made against the member and the
// organisation, so that neither side can use up the share of the other. A draft
// of unknown origin counts as made by its tester. a.org is the organisation of
// the draft.
func (s *Server) checkDraftLimits(ctx context.Context, tx *sql.Tx, a actor, testerID string, testerKey []byte) error {
	now := s.now()
	created, expires := now.Add(-draftLifetime).Unix(), now.Unix()
	byTester := a.tester != ""
	keyLimit, orgLimit := maxDraftsPerTesterByOrg, maxDraftsPerOrg
	if byTester {
		keyLimit, orgLimit = maxDraftsPerTester, maxDraftsByTesters
	}
	below := func(limit int, query string, args ...any) error {
		var open int
		if err := tx.QueryRowContext(ctx, query, args...).Scan(&open); err != nil {
			return err
		}
		if open >= limit {
			return errQuota
		}
		return nil
	}
	if byTester {
		if err := below(maxDraftsPerTester, `SELECT count(*) FROM server_drafts WHERE tester=? AND published=0
			AND created>=? AND expires>=? AND creator IN (tester,'')`, testerID, created, expires); err != nil {
			return err
		}
	} else if err := below(maxDraftsPerMember, `SELECT count(*) FROM server_drafts WHERE org=? AND creator=? AND published=0
		AND created>=? AND expires>=?`, a.org, a.principal, created, expires); err != nil {
		return err
	}
	if err := below(keyLimit, `SELECT count(*) FROM server_drafts AS d JOIN server_testers AS t ON t.id=d.tester
		WHERE d.org=? AND d.published=0 AND d.created>=? AND d.expires>=? AND t.public_key=? AND (d.creator IN (d.tester,''))=?`,
		a.org, created, expires, testerKey, byTester); err != nil {
		return err
	}
	return below(orgLimit, `SELECT count(*) FROM server_drafts WHERE org=? AND published=0 AND created>=? AND expires>=?
		AND (creator IN (tester,'') OR NOT ?)`, a.org, created, expires, byTester)
}

// unissued finds a draft of the caller's organisation and refuses one that is
// in the log. The caller holds s.writes.
func (s *Server) unissued(ctx context.Context, a actor, id string) (draft, error) {
	d, err := s.getDraft(ctx, id, a)
	if err != nil {
		return d, err
	}
	if _, err := s.getIssued(ctx, d.id, d.org); err == nil {
		return d, store.ErrConflict
	} else if !errors.Is(err, store.ErrNotFound) {
		return d, err
	}
	return d, nil
}

func (s *Server) discardDraft(w http.ResponseWriter, r *http.Request, a actor) {
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	if err := s.requireSigner(ctx, a); err != nil {
		failed(w, r, err)
		return
	}
	d, err := s.unissued(ctx, a, r.PathValue("grant"))
	if err != nil {
		failed(w, r, err)
		return
	}
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		if err := deleteDrafts(ctx, tx, `SELECT ?`, d.id); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "grant.draft.discard", d.id)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// withdrawDraft deletes an open draft that the tester made.
func (s *Server) withdrawDraft(w http.ResponseWriter, r *http.Request, a actor) {
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	d, err := s.unissued(ctx, a, r.PathValue("grant"))
	if err == nil && !d.madeByTester() {
		err = errForbidden // The organisation made it.
	}
	if err != nil {
		failed(w, r, err)
		return
	}
	a.org = d.org
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		if err := deleteDrafts(ctx, tx, `SELECT ?`, d.id); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "grant.draft.withdraw", d.id)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type testerDraft struct {
	ID         string `json:"grant_id"`
	OrgID      string `json:"org_id"`
	ExpiresAt  string `json:"not_after"`
	Signers    int    `json:"minimum_signers"`
	RequestKey string `json:"request_key,omitempty"`
}

// testerDrafts lists the open drafts that the tester made. Their number is
// limited, so there are no pages.
func (s *Server) testerDrafts(w http.ResponseWriter, r *http.Request, a actor) {
	if _, err := query(r); err != nil {
		failed(w, r, err)
		return
	}
	now := s.now()
	rows, err := s.state.QueryContext(r.Context(), `SELECT id,org,expires_at,signers,COALESCE(request_key,'') FROM server_drafts
		WHERE tester=? AND creator=tester AND published=0 AND created>=? AND expires>=?
		AND NOT EXISTS (SELECT 1 FROM grants WHERE grants.id=server_drafts.id) ORDER BY seq`,
		a.tester, now.Add(-draftLifetime).Unix(), now.Unix())
	if err != nil {
		failed(w, r, err)
		return
	}
	defer rows.Close()
	drafts := make([]testerDraft, 0)
	for rows.Next() {
		var d testerDraft
		if err := rows.Scan(&d.ID, &d.OrgID, &d.ExpiresAt, &d.Signers, &d.RequestKey); err != nil {
			failed(w, r, err)
			return
		}
		drafts = append(drafts, d)
	}
	if err := rows.Err(); err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"drafts": drafts})
}

func (s *Server) withdrawApproval(w http.ResponseWriter, r *http.Request, a actor) {
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	d, err := s.unissued(ctx, a, r.PathValue("grant"))
	if err != nil {
		failed(w, r, err)
		return
	}
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "DELETE FROM server_approvals WHERE grant_id=? AND principal=?", d.id, a.principal)
		if err := affected(result, err); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "grant.sign.withdraw", d.id)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type draftSummary struct {
	ID        string    `json:"grant_id"`
	ExpiresAt time.Time `json:"not_after"`
	Signers   int       `json:"minimum_signers"`
}

func (s *Server) pendingDrafts(w http.ResponseWriter, r *http.Request, a actor) {
	q, err := query(r, "cursor", "limit")
	cursor, limit, pageErr := pageNumbers(q.Get("cursor"), q.Get("limit"))
	if err != nil || pageErr != nil {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	rows, err := s.state.QueryContext(ctx, `SELECT seq,id,expires_at,signers FROM server_drafts
		WHERE org=? AND published=0 AND expires>=? AND created>=? AND seq>? ORDER BY seq LIMIT ?`,
		a.org, s.now().Unix(), s.now().Add(-draftLifetime).Unix(), cursor, limit+1)
	if err != nil {
		failed(w, r, err)
		return
	}
	var more bool
	result := make([]draftSummary, 0, limit)
	for rows.Next() {
		if int64(len(result)) >= limit {
			more = true
			break
		}
		var d draftSummary
		var expires string
		if err := rows.Scan(&cursor, &d.ID, &expires, &d.Signers); err != nil {
			rows.Close()
			failed(w, r, err)
			return
		}
		d.ExpiresAt, err = time.Parse(timeFormat, expires)
		if err != nil {
			rows.Close()
			failed(w, r, err)
			return
		}
		result = append(result, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		failed(w, r, err)
		return
	}
	pending := make([]draftSummary, 0, len(result))
	err = s.log.View(ctx, func(reader store.Reader) error {
		now := s.now()
		for _, d := range result {
			if !now.Before(d.ExpiresAt) {
				continue
			}
			if _, err := reader.Grant(d.ID); errors.Is(err, store.ErrNotFound) {
				pending = append(pending, d)
			} else if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"drafts": pending, "next_cursor": cursor, "has_more": more})
}

type issuedSummary struct {
	ID           string       `json:"grant_id"`
	Digest       canon.Digest `json:"grant_digest"`
	IssuedAt     time.Time    `json:"issued_at"`
	NotBefore    time.Time    `json:"not_before"`
	NotAfter     time.Time    `json:"not_after"`
	SignerKeyIDs []string     `json:"signer_key_ids"`
	RevokedAt    *time.Time   `json:"revoked_at"`
}

func summariseIssued(issued store.IssuedGrant) issuedSummary {
	summary := issuedSummary{ID: issued.Grant.GrantID, Digest: issued.Entry.GrantDigest, IssuedAt: issued.Entry.IssuedAt,
		NotBefore: issued.Grant.NotBefore, NotAfter: issued.Grant.NotAfter, SignerKeyIDs: issued.Entry.SignerKeyIDs}
	if issued.Revocation != nil {
		summary.RevokedAt = &issued.Revocation.Entry.RevokedAt
	}
	return summary
}

// monitorDigest reads a grant digest as `scopex monitor follow` prints it (hex),
// as JSON output, webhooks and this listing write it (padded base64), or as the
// other routes take it (unpadded base64url).
func monitorDigest(raw string) (canon.Digest, bool) {
	if digest, err := hex.DecodeString(raw); err == nil && len(digest) == len(canon.Digest{}) {
		return canon.Digest(digest), true
	}
	if digest, err := base64.StdEncoding.Strict().DecodeString(raw); err == nil && len(digest) == len(canon.Digest{}) {
		return canon.Digest(digest), true
	}
	return pathDigest(raw)
}

// issuedGrants lists the organisation's issued grants, or the one grant with
// the given digest, so that a public log event can be traced to a grant ID.
func (s *Server) issuedGrants(w http.ResponseWriter, r *http.Request, a actor) {
	q, err := query(r, "cursor", "limit", "digest")
	cursor, limit, pageErr := pageNumbers(q.Get("cursor"), q.Get("limit"))
	if err != nil || pageErr != nil {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	grants := make([]issuedSummary, 0)
	if q.Has("digest") {
		digest, ok := monitorDigest(q.Get("digest"))
		if !ok || q.Has("cursor") || q.Has("limit") {
			failed(w, r, errInvalid)
			return
		}
		err := s.log.View(ctx, func(reader store.Reader) error {
			issued, err := reader.GrantByDigest(a.org, digest)
			if err == nil {
				grants = append(grants, summariseIssued(issued))
			}
			return err
		})
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			failed(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"grants": grants, "next_cursor": cursor, "has_more": false})
		return
	}
	// The log decides what is issued: the published flag can lag behind it.
	rows, err := s.state.QueryContext(ctx, "SELECT seq,id FROM server_drafts WHERE org=? AND seq>? ORDER BY seq LIMIT ?",
		a.org, cursor, limit+1)
	if err != nil {
		failed(w, r, err)
		return
	}
	var more bool
	ids := make([]string, 0, limit)
	for rows.Next() {
		if int64(len(ids)) >= limit {
			more = true
			break
		}
		var id string
		if err := rows.Scan(&cursor, &id); err != nil {
			rows.Close()
			failed(w, r, err)
			return
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		failed(w, r, err)
		return
	}
	err = s.log.View(ctx, func(reader store.Reader) error {
		for _, id := range ids {
			issued, err := reader.Grant(id)
			if errors.Is(err, store.ErrNotFound) {
				continue // Still a draft.
			}
			if err != nil {
				return err
			}
			grants = append(grants, summariseIssued(issued))
		}
		return nil
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": grants, "next_cursor": cursor, "has_more": more})
}

func (s *Server) readGrant(w http.ResponseWriter, r *http.Request, a actor) {
	d, err := s.getDraft(r.Context(), r.PathValue("grant"), a)
	if err != nil {
		failed(w, r, err)
		return
	}
	writeRaw(w, http.StatusOK, d.body)
}

type grantState struct {
	Status     string     `json:"status"`
	Signatures int        `json:"signatures_received"`
	Required   int        `json:"minimum_signers"`
	ByMe       *bool      `json:"approved_by_me,omitempty"` // absent for a tester
	IssuedAt   *time.Time `json:"issued_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
}

// readState tells an owner what became of a grant, for example after the answer
// to an approval or a revocation was lost.
func (s *Server) readState(w http.ResponseWriter, r *http.Request, a actor) {
	state, err := s.stateOf(r.Context(), a, r.PathValue("grant"))
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, state)
}

func (s *Server) stateOf(ctx context.Context, a actor, id string) (grantState, error) {
	d, err := s.getDraft(ctx, id, a)
	if err != nil {
		return grantState{}, err
	}
	g, err := grant.Decode(d.body)
	if err != nil {
		return grantState{}, err
	}
	// Publication deletes the approvals, so they are read before the log.
	approvals, _, err := s.validApprovals(ctx, d)
	if err != nil {
		return grantState{}, err
	}
	state := grantState{Status: "pending", Signatures: len(approvals), Required: d.required}
	mine := slices.ContainsFunc(approvals, func(x priorApproval) bool { return x.principal == a.principal })
	over := !s.now().Before(g.NotAfter)
	issued, err := s.getIssued(ctx, d.id, d.org)
	switch {
	case errors.Is(err, store.ErrNotFound):
		over = over || g.V != grant.Version // Nobody can sign an older format any more.
	case err != nil:
		return grantState{}, err
	default:
		state.Status, state.Signatures, state.IssuedAt, mine = "issued", len(issued.Signatures), &issued.Entry.IssuedAt, false
		if a.tester == "" {
			for _, key := range issued.Entry.SignerKeyIDs {
				owner, err := s.keyOwner(ctx, d.org, key)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return grantState{}, err
				}
				mine = mine || (err == nil && owner.principal == a.principal)
			}
		}
	}
	if over {
		state.Status = "expired"
	}
	if issued.Revocation != nil {
		state.Status, state.RevokedAt = "revoked", &issued.Revocation.Entry.RevokedAt
	}
	if a.tester == "" {
		state.ByMe = &mine
	}
	return state, nil
}

func (s *Server) readBundle(w http.ResponseWriter, r *http.Request, a actor) {
	d, err := s.getDraft(r.Context(), r.PathValue("grant"), a)
	if err != nil {
		failed(w, r, err)
		return
	}
	var raw []byte
	err = s.log.View(r.Context(), func(view store.Reader) error {
		checkpoint, err := view.LatestCheckpoint()
		if err != nil {
			return err
		}
		raw, err = privateBundle(view, d.id, checkpoint)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeRaw(w, http.StatusOK, raw)
}

type keySelection struct {
	KeyID string `json:"key_id"`
}

type signingRequest struct {
	Signature    sig.Envelope `json:"signature"`
	Ceremony     string       `json:"ceremony_id,omitempty"`
	CredentialID []byte       `json:"credential_id,omitempty"`
}

func (s *Server) signOptions(w http.ResponseWriter, r *http.Request, a actor) {
	var input keySelection
	if !readJSON(w, r, &input) {
		return
	}
	ctx := r.Context()
	d, g, err := s.pending(ctx, a, r.PathValue("grant"))
	if err != nil {
		failed(w, r, err)
		return
	}
	owner, key, err := s.approvalKey(ctx, a, input.KeyID)
	if err != nil {
		failed(w, r, err)
		return
	}
	if key.Entry.Alg != sig.WebAuthn {
		failed(w, r, store.ErrConflict)
		return
	}
	if g.IssuedAt.Before(key.Entry.AddedAt) {
		failed(w, r, errKeyNewer)
		return
	}
	c := ceremony{purpose: signGrant, grantID: d.id, keyID: key.Entry.KeyID, challenge: sig.PurposeGrant.Challenge(canon.Sum(d.body))}
	s.sendSignOptions(w, r, a, c, owner)
}

func (s *Server) pending(ctx context.Context, a actor, id string) (draft, grant.Grant, error) {
	d, err := s.getDraft(ctx, id, a)
	if err != nil {
		return d, grant.Grant{}, err
	}
	g, err := grant.Decode(d.body)
	if err != nil {
		return d, g, err
	}
	// A draft of an older format cannot be signed any more: it has to be made again.
	if g.V != grant.Version || !s.now().Before(g.NotAfter) {
		return d, g, store.ErrConflict
	}
	if _, err := s.getIssued(ctx, d.id, d.org); err == nil {
		return d, g, store.ErrConflict
	} else if !errors.Is(err, store.ErrNotFound) {
		return d, g, err
	}
	return d, g, nil
}

type signOptionsResponse struct {
	CeremonyID    string        `json:"ceremony_id"`
	Challenge     canon.Digest  `json:"challenge"`
	Algorithm     sig.Algorithm `json:"alg"`
	RPID          string        `json:"rp_id,omitempty"`
	Credential    []byte        `json:"credential_id,omitempty"`
	TimeoutMillis int64         `json:"timeout_ms"`
	RevokedAt     time.Time     `json:"revoked_at,omitzero"`
}

func (s *Server) sendSignOptions(w http.ResponseWriter, r *http.Request, a actor, c ceremony, owner keyOwner) {
	if err := s.giveCeremony(r, a, &c); err != nil {
		failed(w, r, err)
		return
	}
	result := signOptionsResponse{CeremonyID: c.id, Challenge: c.challenge, Algorithm: owner.algorithm,
		Credential: owner.credential, TimeoutMillis: challengeTTL.Milliseconds(), RevokedAt: c.at}
	if owner.algorithm == sig.WebAuthn {
		result.RPID = s.webPolicy.RPID
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) signatureFor(input signingRequest, owner keyOwner, key store.Key, purpose sig.Purpose, digest canon.Digest) (sig.Envelope, error) {
	env := input.Signature
	if env.Alg != key.Entry.Alg || env.KeyID != owner.keyID {
		return sig.Envelope{}, errInvalid
	}
	if env.Alg == sig.WebAuthn {
		if len(input.CredentialID) == 0 || !authz.Equal(input.CredentialID, owner.credential) {
			return sig.Envelope{}, errInvalid
		}
		if sig.Verify(env, key.Entry.PublicKey, purpose, digest, s.webPolicy) == nil {
			return env, nil
		}
		normal, err := sig.CanonicalES256Signature(env.Signature)
		if err != nil {
			return sig.Envelope{}, errInvalid
		}
		env.Signature = normal
	} else if len(input.CredentialID) != 0 {
		return sig.Envelope{}, errInvalid
	}
	if sig.Verify(env, key.Entry.PublicKey, purpose, digest, s.webPolicy) != nil {
		return sig.Envelope{}, errInvalid
	}
	return env, nil
}

func (s *Server) signDraft(w http.ResponseWriter, r *http.Request, a actor) {
	var input signingRequest
	if !readJSON(w, r, &input) {
		return
	}
	result, err := s.approve(r, a, input)
	if err != nil {
		failedWithDetail(w, r, err)
		return
	}
	if result.bundle != nil {
		writeRaw(w, http.StatusOK, result.bundle)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status": "pending", "signatures_received": result.signatures, "minimum_signers": result.required,
	})
}

type approvalResult struct {
	signatures, required int
	bundle               []byte
}

type priorApproval struct {
	principal      string
	envelope       sig.Envelope
	admin, blocked bool
}

// validApprovals returns the stored approvals that still count, and the
// principals of those that do not. An approval ends with its key, with a block
// of the member, and with the administrator role if the key vouches for that
// role. An unknown member counts as blocked. An approval that a new one could
// not repeat does not count either, because it would stop the issue for good:
// its signature does not verify after a change of public_origin, for example.
func (s *Server) validApprovals(ctx context.Context, d draft) ([]priorApproval, []string, error) {
	rows, err := s.state.QueryContext(ctx, `SELECT a.principal,a.envelope,COALESCE(m.admin,0),COALESCE(m.blocked,1)
		FROM server_approvals AS a LEFT JOIN server_members AS m ON m.org=? AND m.principal=a.principal
		WHERE a.grant_id=? ORDER BY a.principal`, d.org, d.id)
	if err != nil {
		return nil, nil, err
	}
	candidates := make([]priorApproval, 0, d.required)
	for rows.Next() {
		var candidate priorApproval
		var raw []byte
		if err := rows.Scan(&candidate.principal, &raw, &candidate.admin, &candidate.blocked); err != nil {
			rows.Close()
			return nil, nil, err
		}
		if err := canon.Decode(raw, &candidate.envelope); err != nil {
			rows.Close()
			return nil, nil, err
		}
		candidates = append(candidates, candidate)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	approvals := make([]priorApproval, 0, len(candidates))
	var withdrawn []string
	digest := canon.Sum(d.body)
	err = s.log.View(ctx, func(view store.Reader) error {
		for _, candidate := range candidates {
			k, err := view.Key(d.org, candidate.envelope.KeyID)
			if err != nil {
				return err
			}
			if k.Revocation != nil || candidate.blocked || (k.Entry.Assurance == tlog.IDPAdmin && !candidate.admin) ||
				candidate.envelope.Alg != k.Entry.Alg ||
				sig.Verify(candidate.envelope, k.Entry.PublicKey, sig.PurposeGrant, digest, s.webPolicy) != nil ||
				(k.Entry.Alg == sig.WebAuthn && !publicAssertion(candidate.envelope)) {
				withdrawn = append(withdrawn, candidate.principal)
				continue
			}
			approvals = append(approvals, candidate)
		}
		return nil
	})
	return approvals, withdrawn, err
}

// repeatedIssue returns the bundle of a grant that the caller has already helped
// to issue with the same key, for a request whose answer was lost. It returns nil
// for every other grant.
func (s *Server) repeatedIssue(ctx context.Context, a actor, d draft, keyID string) ([]byte, error) {
	var raw []byte
	err := s.log.View(ctx, func(view store.Reader) error {
		issued, err := view.Grant(d.id)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if issued.Entry.OrgID != d.org || issued.Revocation != nil || !slices.Contains(issued.Entry.SignerKeyIDs, keyID) {
			return nil
		}
		cp, err := view.LatestCheckpoint()
		if err != nil {
			return err
		}
		raw, err = privateBundle(view, d.id, cp)
		return err
	})
	if err != nil || raw == nil {
		return nil, err
	}
	_, err = s.ownedKey(ctx, a, keyID)
	return raw, err
}

func (s *Server) approve(r *http.Request, a actor, input signingRequest) (approvalResult, error) {
	var result approvalResult
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		return result, err
	}
	defer unlock()
	d, err := s.getDraft(ctx, r.PathValue("grant"), a)
	if err != nil {
		return result, err
	}
	if result.bundle, err = s.repeatedIssue(ctx, a, d, input.Signature.KeyID); err != nil || result.bundle != nil {
		return result, err
	}
	d, g, err := s.pending(ctx, a, d.id)
	if err != nil {
		return result, err
	}
	owner, key, err := s.approvalKey(ctx, a, input.Signature.KeyID)
	if err != nil {
		return result, err
	}
	if g.IssuedAt.Before(key.Entry.AddedAt) {
		return result, errKeyNewer
	}
	previous, withdrawn, err := s.validApprovals(ctx, d)
	if err != nil {
		return result, err
	}
	envelopes := make([]sig.Envelope, 0, len(previous)+1)
	for _, old := range previous {
		if old.principal == a.principal {
			if old.envelope.KeyID != key.Entry.KeyID {
				return result, store.ErrConflict
			}
			// The approval is stored and its answer was lost.
			result.signatures, result.required = len(previous), d.required
			return result, nil
		}
		envelopes = append(envelopes, old.envelope)
	}
	digest := canon.Sum(d.body)
	if key.Entry.Alg == sig.WebAuthn {
		c, err := s.takeCeremony(r, a, signGrant, input.Ceremony, d.id, key.Entry.KeyID)
		if err != nil {
			return result, err
		}
		if c.challenge != sig.PurposeGrant.Challenge(digest) {
			return result, errCeremonyExpired
		}
	} else if input.Ceremony != "" {
		return result, errInvalid
	}
	signature, err := s.signatureFor(input, owner, key, sig.PurposeGrant, digest)
	if err != nil {
		return result, err
	}
	// The key has to be able to revoke what it issues.
	if signature.Alg == sig.WebAuthn && !publicAssertion(signature) {
		return result, errNotPublishable
	}
	envelopes = append(envelopes, signature)
	result.signatures, result.required = len(envelopes), d.required
	if result.signatures < result.required {
		err := s.saveApproval(ctx, a, d, signature, withdrawn)
		return result, err
	}
	if err := s.dailyLimit(ctx, s.cfg.GrantsPerOrgDay,
		`SELECT issue_idx FROM grants WHERE org_id=? ORDER BY issue_idx DESC`, d.org); err != nil {
		return result, err
	}
	if err := s.audit(ctx, s.state, a, "grant.issue.requested", d.id); err != nil {
		return result, err
	}
	err = s.appendLog(ctx, func(writer store.Writer) error {
		if !s.now().Before(g.NotAfter) {
			return store.ErrConflict
		}
		_, err := writer.IssueGrant(g, envelopes, s.webPolicy)
		return err
	}, func(reader store.Reader, cp store.Checkpoint) error {
		var err error
		result.bundle, err = privateBundle(reader, d.id, cp)
		return err
	})
	if err != nil {
		return result, err
	}
	s.recordPublication(ctx, a, d.id)
	return result, nil
}

func (s *Server) saveApproval(ctx context.Context, a actor, d draft, signature sig.Envelope, withdrawn []string) error {
	raw, err := canon.Marshal(signature)
	if err != nil {
		return err
	}
	return transact(ctx, s.state, func(tx *sql.Tx) error {
		for _, principal := range withdrawn {
			if _, err := tx.ExecContext(ctx, "DELETE FROM server_approvals WHERE grant_id=? AND principal=?", d.id, principal); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO server_approvals(grant_id,principal,key_id,envelope) VALUES (?,?,?,?)",
			d.id, a.principal, signature.KeyID, raw); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "grant.sign", d.id)
	})
}

func (s *Server) recordPublication(ctx context.Context, a actor, grantID string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	err := transact(ctx, s.state, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "UPDATE server_drafts SET published=1 WHERE id=?", grantID)
		if err := affected(result, err); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM server_approvals WHERE grant_id=?", grantID); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, a, "grant.sign", grantID); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "grant.issue", grantID)
	})
	if err != nil {
		s.logger.Error("publication projection update failed", "request_id", requestID(ctx))
	}
}

func (s *Server) revocationOptions(w http.ResponseWriter, r *http.Request, a actor) {
	var input keySelection
	if !readJSON(w, r, &input) {
		return
	}
	ctx := r.Context()
	d, err := s.getDraft(ctx, r.PathValue("grant"), a)
	if err != nil {
		failed(w, r, err)
		return
	}
	g, err := s.getIssued(ctx, d.id, a.org)
	if err != nil {
		failed(w, r, err)
		return
	}
	if g.Revocation != nil {
		failed(w, r, store.ErrConflict)
		return
	}
	owner, key, err := s.activeKey(ctx, a, input.KeyID)
	if err != nil {
		failed(w, r, err)
		return
	}
	at := s.now()
	if at.Before(g.Entry.IssuedAt) || at.Before(key.Entry.AddedAt) {
		failed(w, r, store.ErrConflict)
		return
	}
	digest, err := tlog.RevocationDigest(a.org, g.Entry.GrantDigest, at)
	if err != nil {
		failed(w, r, err)
		return
	}
	s.sendSignOptions(w, r, a, ceremony{purpose: revokeGrant, grantID: d.id, keyID: key.Entry.KeyID,
		challenge: revocationChallenge(key.Entry.Alg, digest), at: at}, owner)
}

// revocationChallenge is what the options answer. An authenticator signs the
// challenge as it is. The holder of a raw key gets the plain revocation digest
// to compare with their own and signs it for sig.PurposeRevocation.
func revocationChallenge(alg sig.Algorithm, digest canon.Digest) canon.Digest {
	if alg == sig.WebAuthn {
		return sig.PurposeRevocation.Challenge(digest)
	}
	return digest
}

// revokeGrant answers with the signed status that proves the revocation in the
// log. A repeated request gets the proof of the revocation that exists.
func (s *Server) revokeGrant(w http.ResponseWriter, r *http.Request, a actor) {
	params, err := query(r, "from")
	if err != nil {
		failed(w, r, err)
		return
	}
	var from int64
	if params.Has("from") {
		if from, err = index(params.Get("from")); err != nil {
			failed(w, r, err)
			return
		}
	}
	var input signingRequest
	if !readJSON(w, r, &input) {
		return
	}
	status, q, err := s.applyRevocation(r, a, input, from)
	if err != nil {
		failed(w, r, err)
		return
	}
	if status == nil {
		s.signedStatus(w, r, q)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// applyRevocation returns no status if the grant was revoked before. The query
// asks for the status since tree size from, or since the issue if from is 0.
func (s *Server) applyRevocation(r *http.Request, a actor, input signingRequest, from int64) (*verify.RevocationStatus, verify.RevocationQuery, error) {
	var q verify.RevocationQuery
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		return nil, q, err
	}
	defer unlock()
	d, err := s.getDraft(ctx, r.PathValue("grant"), a)
	if err != nil {
		return nil, q, err
	}
	g, err := s.getIssued(ctx, d.id, a.org)
	if err != nil {
		return nil, q, err
	}
	if from == 0 {
		from = g.Index + 1
	} else if err := s.checkFrom(ctx, g.Index, from); err != nil {
		return nil, q, err
	}
	q = verify.RevocationQuery{V: verify.RevocationStatusVersion, OrgID: a.org, GrantDigest: g.Entry.GrantDigest,
		SignerKeyIDs: g.Entry.SignerKeyIDs, From: from}
	if g.Revocation != nil {
		return nil, q, nil
	}
	owner, key, err := s.activeKey(ctx, a, input.Signature.KeyID)
	if err != nil {
		return nil, q, err
	}
	c, err := s.takeCeremony(r, a, revokeGrant, input.Ceremony, d.id, key.Entry.KeyID)
	if err != nil {
		return nil, q, err
	}
	digest, err := tlog.RevocationDigest(a.org, g.Entry.GrantDigest, c.at)
	if err != nil || c.challenge != revocationChallenge(key.Entry.Alg, digest) || c.at.After(s.now()) {
		return nil, q, errInvalid
	}
	signature, err := s.signatureFor(input, owner, key, sig.PurposeRevocation, digest)
	if err != nil {
		return nil, q, err
	}
	if signature.Alg == sig.WebAuthn && !publicAssertion(signature) {
		return nil, q, errNotPublishable
	}
	entry := tlog.Entry{Type: tlog.GrantRevoke, OrgID: a.org, GrantDigest: g.Entry.GrantDigest,
		RevokedAt: c.at, RevocationSignature: &signature}
	if err := s.audit(ctx, s.state, a, "grant.revoke.requested", d.id); err != nil {
		return nil, q, err
	}
	var status verify.RevocationStatus
	err = s.appendLog(ctx, func(writer store.Writer) error {
		_, err := writer.RevokeGrant(entry, s.webPolicy)
		return err
	}, func(reader store.Reader, _ store.Checkpoint) error {
		var err error
		status, err = evidence.Status(reader, q, s.signer, s.now())
		return err
	})
	if err != nil {
		return nil, q, err
	}
	s.auditCommitted(ctx, a, "grant.revoke", d.id)
	return &status, q, nil
}

// checkFrom refuses a tree size for which no proof exists before anything is
// written: a mistake in it must not undo a revocation halfway.
func (s *Server) checkFrom(ctx context.Context, issue, from int64) error {
	return s.log.View(ctx, func(reader store.Reader) error {
		cp, err := reader.LatestCheckpoint()
		if err == nil && (from <= issue || from > cp.Head.Size) {
			err = errInvalid
		}
		return err
	})
}

// androidPackage is the form of an application ID.
var androidPackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)

// Revocation envelopes are public. Authenticate the original bytes in core and
// cap the data that the ceremony can carry in the public leaf.
func publicAssertion(signature sig.Envelope) bool {
	if len(signature.AuthenticatorData) != 37 {
		return false
	}
	var fields map[string]jsontext.Value
	if canon.Decode(signature.ClientDataJSON, &fields) != nil {
		return false
	}
	for name, raw := range fields {
		switch name {
		case "type", "challenge", "origin", "crossOrigin":
		case "other_keys_can_be_added_here":
			// Chromium can add this fixed field to ordinary assertions.
			var value string
			if canon.Decode(raw, &value) != nil || value != "do not compare clientDataJSON against a template. See https://goo.gl/yabPex" {
				return false
			}
		case "androidPackageName":
			// Browsers on Android can add their own name.
			var value string
			if canon.Decode(raw, &value) != nil || len(value) > 100 || !androidPackage.MatchString(value) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (s *Server) grantRoutes() {
	s.mux.HandleFunc("POST /v1/tester/drafts", s.testerRoute(s.createDraft))
	s.mux.HandleFunc("GET /v1/tester/drafts", s.testerRoute(s.testerDrafts))
	s.mux.HandleFunc("DELETE /v1/tester/drafts/{grant}", withoutBody(s.testerRoute(s.withdrawDraft)))
	s.mux.HandleFunc("POST /v1/org/drafts", s.orgRoute(true, s.createDraft))
	s.mux.HandleFunc("GET /v1/org/drafts", s.orgRoute(false, s.pendingDrafts))
	s.mux.HandleFunc("DELETE /v1/org/drafts/{grant}", withoutBody(s.orgRoute(true, s.discardDraft)))
	s.mux.HandleFunc("DELETE /v1/org/drafts/{grant}/approval", withoutBody(s.orgRoute(true, s.withdrawApproval)))
	s.mux.HandleFunc("GET /v1/org/grants", s.orgRoute(false, s.issuedGrants))
	s.mux.HandleFunc("GET /v1/grants/{grant}", s.ownerRoute(false, s.readGrant))
	s.mux.HandleFunc("GET /v1/grants/{grant}/state", s.ownerRoute(false, s.readState))
	s.mux.HandleFunc("GET /v1/grants/{grant}/bundle", s.ownerRoute(false, s.readBundle))
	s.mux.HandleFunc("POST /v1/org/drafts/{grant}/sign/options", s.orgRoute(true, s.signOptions))
	s.mux.HandleFunc("POST /v1/org/drafts/{grant}/sign", s.orgRoute(true, s.signDraft))
	s.mux.HandleFunc("POST /v1/org/grants/{grant}/revoke/options", s.orgRoute(true, s.revocationOptions))
	s.mux.HandleFunc("POST /v1/org/grants/{grant}/revoke", s.orgRoute(true, s.revokeGrant))
}
