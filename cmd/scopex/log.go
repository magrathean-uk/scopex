package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

func checkpointIn(w store.Writer, origin, private string) (store.Checkpoint, error) {
	public, err := tlog.VerifierKey(private)
	if err != nil {
		return store.Checkpoint{}, err
	}
	latest, err := w.LatestCheckpoint()
	switch {
	case err == nil:
		if _, err := tlog.VerifyCheckpoint(latest.Signed, origin, public); err != nil {
			return store.Checkpoint{}, errors.New("signing key or origin differs from the recorded log")
		}
	case !errors.Is(err, store.ErrNotFound):
		return store.Checkpoint{}, err
	}
	head, signed, err := tlog.NewCheckpoint(w, origin, private, time.Now().UTC())
	if err != nil {
		return store.Checkpoint{}, err
	}
	if len(latest.Signed) > 0 && latest.Head == head {
		return latest, nil
	}
	cp := store.Checkpoint{Head: head, Signed: signed}
	return cp, w.SaveCheckpoint(cp.Signed, cp.Extras)
}

func (c *command) logCheckpoint(ctx context.Context, args []string) (int, error) {
	f := flags("log checkpoint")
	path := f.String("db", localDatabase, "SQLite database file")
	privatePath := f.String("log-key", "", "private signed-note log key file")
	origin := f.String("origin", localOrigin, "log origin")
	out := f.String("out", "", "new checkpoint file (optional)")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if *out != "" && !available(*out) {
		return 2, errors.New("choose an unused checkpoint output path")
	}
	private, err := privateBytes(*privatePath)
	if err != nil {
		return 2, err
	}
	db, err := store.OpenSQLite(ctx, *path)
	if err != nil {
		return 2, err
	}
	defer db.Close()
	var cp store.Checkpoint
	err = db.Update(ctx, func(w store.Writer) error {
		cp, err = checkpointIn(w, *origin, strings.TrimSpace(string(private)))
		return err
	})
	if err != nil {
		return 2, err
	}
	if *out != "" {
		if err := writeFile(*out, cp.Signed, 0o644); err != nil {
			return 2, err
		}
	}
	plain := strings.TrimSuffix(string(cp.Signed), "\n")
	if *out != "" {
		plain = fmt.Sprintf("checkpoint saved at size %d", cp.Head.Size)
	}
	return 0, c.output(map[string]any{"size": cp.Head.Size, "checkpoint": string(cp.Signed)}, plain)
}

func (c *command) logProve(ctx context.Context, args []string) (int, error) {
	f := flags("log prove")
	path := f.String("db", localDatabase, "SQLite database file")
	from := f.Int64("from", -1, "old tree size for a consistency proof")
	index := f.Int64("index", -1, "leaf index for an inclusion proof")
	to := f.Int64("to", -1, "new tree size (default current leaf count)")
	out := f.String("out", "", "new proof file (optional)")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if (*from >= 0) == (*index >= 0) || *from < -1 || *index < -1 || *to < -1 {
		return 2, errors.New("specify either --from or --index and an optional --to")
	}
	db, err := openExisting(ctx, *path)
	if err != nil {
		return 2, err
	}
	defer db.Close()
	var proof any
	err = db.View(ctx, func(r store.Reader) error {
		size := *to
		if size == -1 {
			n, err := r.LeafCount()
			if err != nil {
				return err
			}
			size = n
		}
		var err error
		if *from >= 0 {
			proof, err = tlog.ProveConsistency(r, *from, size)
		} else {
			proof, err = tlog.ProveInclusion(r, size, *index)
		}
		return err
	})
	if err != nil {
		return 2, err
	}
	data, err := canon.Marshal(proof)
	if err != nil {
		return 2, err
	}
	if *out != "" {
		if err := writeFile(*out, data, 0o644); err != nil {
			return 2, err
		}
	}
	return 0, c.output(proof, string(data))
}

func (c *command) logVerifyConsistency(_ context.Context, args []string) (int, error) {
	f := flags("log verify-consistency")
	oldPath := f.String("old", "", "older signed checkpoint file")
	newPath := f.String("new", "", "newer signed checkpoint file")
	proofPath := f.String("proof", "", "consistency proof file")
	publicPath := f.String("log-public-key", "", "trusted signed-note public key file")
	origin := f.String("origin", localOrigin, "expected log origin")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	oldWire, err := readFile(*oldPath, tlog.MaxCheckpointBytes)
	if err != nil {
		return 2, err
	}
	newWire, err := readFile(*newPath, tlog.MaxCheckpointBytes)
	if err != nil {
		return 2, err
	}
	proofWire, err := readFile(*proofPath, 8<<10)
	if err != nil {
		return 2, err
	}
	public, err := readFile(*publicPath, 512)
	if err != nil {
		return 2, err
	}
	old, oldErr := tlog.VerifyCheckpoint(oldWire, *origin, strings.TrimSpace(string(public)))
	current, newErr := tlog.VerifyCheckpoint(newWire, *origin, strings.TrimSpace(string(public)))
	var proof tlog.ConsistencyProof
	if oldErr != nil || newErr != nil || canon.Decode(proofWire, &proof) != nil ||
		tlog.VerifyConsistency(old, current, proof) != nil {
		return 1, c.output(map[string]verify.Status{"status": verify.Invalid}, string(verify.Invalid))
	}
	return 0, c.output(map[string]verify.Status{"status": verify.Valid}, string(verify.Valid))
}
