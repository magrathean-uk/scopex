package anchor

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"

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
	submit string
	key    witnessKey
}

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
	if prove == nil || len(endpoints) == 0 || len(endpoints) > maxWitnesses || require < 1 {
		return nil, errors.New("witness client requires endpoints, a positive quorum and a proof source")
	}
	policy := WitnessPolicy{Require: require}
	for _, witness := range endpoints {
		policy.Keys = append(policy.Keys, witness.VerifierKey)
	}
	keys, err := policy.keys()
	if err != nil {
		return nil, err
	}
	var remotes []witnessRemote
	for _, witness := range endpoints {
		u, err := endpoint(witness.URL)
		if err != nil {
			return nil, err
		}
		// The verifier key has already been validated by policy.keys.
		key, _ := parseWitnessKey(witness.VerifierKey)
		remotes = append(remotes, witnessRemote{u.JoinPath("add-checkpoint").String(), keys[key.keyIdentity]})
	}
	return &WitnessClient{remotes: remotes, require: require, prove: prove}, nil
}

// Augment implements tlog.Augmenter. Verified partial evidence is returned
// alongside an error if the quorum is unavailable.
func (w *WitnessClient) Augment(ctx context.Context, signed []byte) (tlog.Extras, error) {
	cp, err := parseCheckpoint(signed)
	if err != nil {
		return tlog.Extras{}, err
	}
	if cp.Size == 0 {
		// The canonical root is also checked by each witness.
		if err := tlog.VerifyConsistency(emptyHead(cp.Origin), cp.Head, tlog.ConsistencyProof{}); err != nil {
			return tlog.Extras{}, err
		}
	}
	type response struct {
		index int
		line  []byte
		err   error
	}
	responses := make(chan response, len(w.remotes))
	for i, remote := range w.remotes {
		go func() {
			line, err := w.submit(ctx, cp, remote)
			responses <- response{i, line, err}
		}()
	}
	lines := make([][]byte, len(w.remotes))
	var failures []error
	for range w.remotes {
		select {
		case res := <-responses:
			lines[res.index] = res.line
			if res.err != nil {
				failures = append(failures, fmt.Errorf("witness %d: %w", res.index+1, res.err))
			}
		case <-ctx.Done():
			return tlog.Extras{}, ctx.Err()
		}
	}
	var extras tlog.Extras
	for _, line := range lines {
		if len(line) != 0 {
			extras.Cosignatures = append(extras.Cosignatures, line)
		}
	}
	if len(extras.Cosignatures) < w.require {
		return extras, errors.Join(append([]error{errors.New("witness quorum not met")}, failures...)...)
	}
	if w.Report != nil {
		for _, failure := range failures {
			w.Report(failure)
		}
	}
	return extras, nil
}

func (w *WitnessClient) submit(ctx context.Context, cp checkpoint, remote witnessRemote) ([]byte, error) {
	var from int64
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
		body = append(body, cp.signed...)
		data, status, headers, err := httpRequest(ctx, http.MethodPost, remote.submit,
			body, "text/plain", "text/plain; charset=utf-8", maxWitnessNote)
		if err != nil {
			return nil, err
		}
		switch status {
		case http.StatusOK:
			lines, err := parseSignatureLines(data)
			if err != nil {
				return nil, err
			}
			for _, line := range lines {
				if line.keyIdentity == remote.key.keyIdentity {
					if !verifyLine(remote.key, cp, line) {
						return nil, errors.New("witness response signature is invalid")
					}
					return []byte(line.wire), nil
				}
			}
			return nil, errors.New("witness response lacks the configured signature")
		case http.StatusConflict:
			media, _, _ := mime.ParseMediaType(headers.Get("Content-Type"))
			size, ended := strings.CutSuffix(string(data), "\n")
			next, err := parseSize(size)
			if media != witnessSizeMedia || !ended || err != nil || next <= from || next > cp.Size {
				return nil, errors.New("witness returned an incompatible checkpoint size")
			}
			from = next
		default:
			return nil, fmt.Errorf("witness returned HTTP %d", status)
		}
	}
	return nil, errors.New("witness state changed too often")
}

func emptyHead(origin string) tlog.Head {
	return tlog.Head{Origin: origin, Root: sha256.Sum256(nil)}
}
