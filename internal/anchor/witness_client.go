package anchor

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// ConsistencySource supplies an RFC 6962 path from a witness's last size.
type ConsistencySource func(ctx context.Context, from, to int64) (tlog.ConsistencyProof, error)

// StoreConsistency adapts the core log store. The snapshot is released before
// contacting a witness.
func StoreConsistency(s store.Store) ConsistencySource {
	return func(ctx context.Context, from, to int64) (proof tlog.ConsistencyProof, err error) {
		err = s.View(ctx, func(r store.Reader) error {
			proof, err = tlog.ProveConsistency(r, from, to)
			return err
		})
		return proof, err
	}
}

// WitnessEndpoint pairs the configured submission prefix with its pinned key.
type WitnessEndpoint struct {
	URL         string
	VerifierKey string
}

type witnessRemote struct {
	base *url.URL
	key  cosign.Key
}

// Cosigning is what one round of asking the witnesses gave. It can hold both
// verified evidence and failures, whether or not the quorum was met.
type Cosigning struct {
	Cosignatures [][]byte
	Failures     []WitnessFailure
}

// ErrWitnessQuorum means that fewer witnesses cosigned than the quorum asks for.
var ErrWitnessQuorum = errors.New("witness quorum not met")

// WitnessFailure says why one witness did not cosign.
type WitnessFailure struct {
	Witness int // Position in the configuration, from 1.
	Err     error
}

func (f WitnessFailure) Error() string { return fmt.Sprintf("witness %d: %v", f.Witness, f.Err) }
func (f WitnessFailure) Unwrap() error { return f.Err }

// LargerTreeError means that a witness says it has already cosigned a larger tree
// of this log. If the log itself has no tree of that size, it was rolled back. The
// size is the witness's word alone: only the checkpoint in the ConflictError around
// it can prove it.
type LargerTreeError struct{ Size int64 }

func (e *LargerTreeError) Error() string {
	return fmt.Sprintf("the witness has already seen a larger tree, of size %d", e.Size)
}

// ConflictError means that a witness did not cosign because it holds another tree
// of this log, or says so. Checkpoint is the newest one that it holds, or nil if it
// gave none. Nothing about it is verified: it proves a conflict only if the log's own
// key signed it and the log does not contain its tree.
type ConflictError struct {
	Err        error
	Checkpoint []byte
}

func (e *ConflictError) Error() string { return e.Err.Error() }
func (e *ConflictError) Unwrap() error { return e.Err }

// WitnessClient collects C2SP signature lines in configuration order. It does
// not retain a remote witness's size and can recover after a client restart.
type WitnessClient struct {
	remotes []witnessRemote
	require int
	prove   ConsistencySource

	// Report, if set before use, receives the failure of each numbered witness
	// when the others still meet the quorum.
	Report func(error)
}

var _ tlog.Augmenter = (*WitnessClient)(nil)

func NewWitnessClient(endpoints []WitnessEndpoint, require int, prove ConsistencySource) (*WitnessClient, error) {
	if prove == nil || len(endpoints) == 0 || len(endpoints) > cosign.MaxWitnesses || require < 1 {
		return nil, errors.New("witness client requires endpoints, a positive quorum and a proof source")
	}
	policy := cosign.Policy{Require: require}
	for _, witness := range endpoints {
		policy.Keys = append(policy.Keys, witness.VerifierKey)
	}
	keys, err := policy.ParseKeys()
	if err != nil {
		return nil, err
	}
	var remotes []witnessRemote
	for _, witness := range endpoints {
		u, err := endpoint(witness.URL)
		if err != nil {
			return nil, err
		}
		// The verifier key has already been validated by ParseKeys.
		key, _ := cosign.ParseKey(witness.VerifierKey)
		remotes = append(remotes, witnessRemote{u, keys[key.KeyIdentity]})
	}
	return &WitnessClient{remotes: remotes, require: require, prove: prove}, nil
}

// Augment implements tlog.Augmenter. Verified partial evidence is returned
// alongside an error if the quorum is unavailable.
func (w *WitnessClient) Augment(ctx context.Context, signed []byte) (tlog.Extras, error) {
	collected, err := w.collect(ctx, signed, nil)
	return tlog.Extras{Cosignatures: collected.Cosignatures}, err
}

// collect asks the witnesses whose valid cosignature is not among held.
func (w *WitnessClient) collect(ctx context.Context, signed []byte, held [][]byte) (Cosigning, error) {
	cp, err := cosign.ParseCheckpoint(signed)
	if err != nil {
		return Cosigning{}, err
	}
	if cp.Size == 0 {
		// The canonical root is also checked by each witness.
		if err := tlog.VerifyConsistency(emptyHead(cp.Origin), cp.Head, tlog.ConsistencyProof{}); err != nil {
			return Cosigning{}, err
		}
	}
	type response struct {
		index int
		line  []byte
		err   error
	}
	responses := make(chan response, len(w.remotes))
	lines := make([][]byte, len(w.remotes))
	waiting := 0
	for i, remote := range w.remotes {
		if lines[i] = heldLine(remote.key, cp, held); lines[i] != nil {
			continue
		}
		waiting++
		go func() {
			line, err := w.submit(ctx, cp, remote)
			responses <- response{i, line, err}
		}()
	}
	var result Cosigning
	// Every request ends with ctx. A witness that was too slow is then a failure
	// like any other and does not cost the cosignatures of the rest.
	for range waiting {
		res := <-responses
		lines[res.index] = res.line
		if res.err != nil {
			result.Failures = append(result.Failures, WitnessFailure{res.index + 1, res.err})
		}
	}
	slices.SortFunc(result.Failures, func(a, b WitnessFailure) int { return a.Witness - b.Witness })
	for _, line := range lines {
		if len(line) != 0 {
			result.Cosignatures = append(result.Cosignatures, line)
		}
	}
	if len(result.Cosignatures) < w.require {
		failures := []error{ErrWitnessQuorum}
		for _, failure := range result.Failures {
			failures = append(failures, failure)
		}
		return result, errors.Join(failures...)
	}
	if w.Report != nil {
		for _, failure := range result.Failures {
			w.Report(failure)
		}
	}
	return result, nil
}

func heldLine(key cosign.Key, cp cosign.Checkpoint, held [][]byte) []byte {
	for _, wire := range held {
		lines, err := cosign.ParseSignatureLines(wire)
		if err != nil || len(lines) != 1 {
			continue
		}
		if _, ok := key.Verify(cp, lines[0]); ok {
			return wire
		}
	}
	return nil
}

func (w *WitnessClient) submit(ctx context.Context, cp cosign.Checkpoint, remote witnessRemote) ([]byte, error) {
	var from int64
	submit := remote.base.JoinPath("add-checkpoint").String()
	// One conflict is normal after a restart. The additional attempt tolerates
	// a concurrent publisher advancing the remote between requests.
	for range 3 {
		proof := tlog.ConsistencyProof{From: from, To: cp.Size}
		if from > 0 && from < cp.Size {
			var err error
			proof, err = w.prove(ctx, from, cp.Size)
			if err != nil {
				return nil, errors.New("could not produce witness consistency proof")
			}
		}
		if proof.From != from || proof.To != cp.Size || len(proof.Hashes) > witnessProofLimit {
			return nil, errors.New("invalid local witness consistency proof shape")
		}
		body := fmt.Appendf(nil, "old %d\n", from)
		for _, hash := range proof.Hashes {
			body = append(body, base64.StdEncoding.EncodeToString(hash[:])...)
			body = append(body, '\n')
		}
		body = append(body, '\n')
		body = append(body, cp.Signed...)
		data, status, headers, err := httpRequest(ctx, http.MethodPost, submit,
			body, "text/plain", "text/plain; charset=utf-8", cosign.MaxNote)
		if err != nil {
			return nil, err
		}
		switch status {
		case http.StatusOK:
			lines, err := cosign.ParseSignatureLines(data)
			if err != nil {
				return nil, err
			}
			for _, line := range lines {
				if line.KeyIdentity == remote.key.KeyIdentity {
					if _, ok := remote.key.Verify(cp, line); !ok {
						return nil, errors.New("witness response signature is invalid")
					}
					return []byte(line.Wire), nil
				}
			}
			return nil, errors.New("witness response lacks the configured signature")
		case http.StatusConflict:
			media, _, _ := mime.ParseMediaType(headers.Get("Content-Type"))
			size, ended := strings.CutSuffix(string(data), "\n")
			next, err := cosign.ParseSize(size)
			if media != witnessSizeMedia || !ended || err != nil || next <= from {
				return nil, remote.conflict(ctx, cp.Origin, errors.New("witness returned an incompatible checkpoint size"))
			}
			if next > cp.Size {
				return nil, remote.conflict(ctx, cp.Origin, &LargerTreeError{next})
			}
			from = next
		case http.StatusUnprocessableEntity:
			return nil, remote.conflict(ctx, cp.Origin, errors.New("the witness refused the checkpoint as inconsistent with the tree that it holds"))
		default:
			return nil, fmt.Errorf("witness returned HTTP %d", status)
		}
	}
	return nil, remote.conflict(ctx, cp.Origin, errors.New("witness state changed too often"))
}

// conflict asks the witness for the checkpoint that it holds.
func (r witnessRemote) conflict(ctx context.Context, origin string, cause error) error {
	target := r.base.JoinPath(fmt.Sprintf("%x", sha256.Sum256([]byte(origin))), "checkpoint").String()
	data, status, _, err := httpRequest(ctx, http.MethodGet, target, nil, "text/plain", "", cosign.MaxNote)
	if err != nil || status != http.StatusOK {
		data = nil
	}
	return &ConflictError{cause, data}
}

func emptyHead(origin string) tlog.Head {
	return tlog.Head{Origin: origin, Root: sha256.Sum256(nil)}
}
