package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// logSigner loads the log key and binds it to the origin it was made for.
func logSigner(path, origin string) (*logsign.Signer, error) {
	private, err := privateBytes(path)
	if err != nil {
		return nil, err
	}
	signer, err := logsign.New(origin, strings.TrimSpace(string(private)))
	if err != nil {
		return nil, fmt.Errorf("%w; -log-key and -origin must belong together", err)
	}
	return signer, nil
}

func (c *command) logCheckpoint(ctx context.Context, args []string) (int, error) {
	f := flags("log checkpoint")
	path := f.String("db", localDatabase, descDBExisting)
	privatePath := f.String("log-key", "", descLogKey)
	origin := f.String("origin", localOrigin, descOrigin)
	refresh := f.Bool("refresh", false, "Sign a new checkpoint with the current time even if the log has not grown. "+
		"It starts without witness cosignatures and Bitcoin timestamp, so collect them again. Default: off.")
	out := f.String("out", "", newFile("checkpoint")+" Optional. See Output below for what is printed.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if *out != "" {
		if err := checkOutput(f, "out", *out, false); err != nil {
			return 2, err
		}
	}
	if err := flagsRequired(f, "log-key"); err != nil {
		return 2, err
	}
	signer, err := logSigner(*privatePath, *origin)
	if err != nil {
		return 2, err
	}
	var cp store.Checkpoint
	err = c.appendLog(ctx, *path, store.Existing, func(w store.Writer) (store.Checkpoint, error) {
		now := time.Now().UTC()
		cp, err = signer.Publish(w, now)
		if err != nil || !*refresh || !cp.Head.Time.Before(now) {
			return cp, err
		}
		cp, err = signer.Fresh(w, now)
		if err != nil {
			return cp, err
		}
		return cp, w.SaveCheckpoint(cp.Signed, cp.Extras)
	})
	if err != nil {
		return 2, err
	}
	if *out != "" {
		if err := writeFile(*out, cp.Signed, 0o644); err != nil {
			return 2, fmt.Errorf("checkpoint saved in the log; run log checkpoint again without -refresh to write the same one to an unused path: %w", err)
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
	path := f.String("db", localDatabase, descDBExisting)
	from := f.Int64("from", -1, "Old tree `size` for a consistency proof. Use this or -index.")
	index := f.Int64("index", -1, "Leaf `number` for an inclusion proof. Use this or -from.")
	to := f.Int64("to", -1, "New tree `size`. Default: the size of the latest saved checkpoint, which standard error then names.")
	out := f.String("out", "", newFile("proof")+" Optional. The proof is printed in full either way.")
	entryOut := f.String("entry-out", "", newFile("log entry")+" Optional, only with -index. It must differ from -out. It gets the entry that the proof is about, as log verify-inclusion needs it.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if (*from >= 0) == (*index >= 0) || *from < -1 || *index < -1 || *to < -1 {
		return 2, errors.New("specify either --from or --index and an optional --to")
	}
	if *entryOut != "" && *index < 0 {
		return 2, flagError(f, "entry-out", "needs -index")
	}
	for name, path := range map[string]string{"out": *out, "entry-out": *entryOut} {
		if path != "" {
			if err := checkOutput(f, name, path, false); err != nil {
				return 2, err
			}
		}
	}
	if *out != "" && *entryOut != "" {
		same, err := sameOutput(*out, *entryOut)
		if err != nil {
			return 2, err
		}
		if same {
			return 2, flagError(f, "entry-out", "must differ from -out")
		}
	}
	db, err := openExisting(ctx, *path)
	if err != nil {
		return 2, err
	}
	defer db.Close()
	var proof any
	var entry []byte
	size := *to
	err = db.View(ctx, func(r store.Reader) error {
		count, err := r.LeafCount()
		if err != nil {
			return err
		}
		if size == -1 {
			// Only a signed size can be compared with anything. The leaf count
			// runs ahead of it after each change that signed no checkpoint.
			cp, err := r.LatestCheckpoint()
			if errors.Is(err, store.ErrNotFound) {
				return errors.New("the log has no checkpoint yet; run 'scopex log checkpoint' first, or give -to")
			}
			if err != nil {
				return err
			}
			size = cp.Head.Size
			fmt.Fprintf(c.err, "note: proof for the latest checkpoint, size %d\n", size)
			if count > size {
				fmt.Fprintf(c.err, "note: newer entries that no checkpoint covers yet: %d; run 'scopex log checkpoint'\n", count-size)
			}
		}
		switch {
		case size > count:
			return fmt.Errorf("the log has %d entries, fewer than -to asks for", count)
		case *from > size:
			return fmt.Errorf("-from is larger than the new tree size %d", size)
		case *from >= 0:
			proof, err = tlog.ProveConsistency(r, *from, size)
			return err
		case *index >= size:
			return fmt.Errorf("a tree of size %d has no entry with that -index; entries are numbered from 0", size)
		}
		if entry, err = r.Leaf(*index); err != nil {
			return err
		}
		proof, err = tlog.ProveInclusion(r, size, *index)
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
	if *entryOut != "" {
		if err := writeFile(*entryOut, entry, 0o644); err != nil {
			return 2, err
		}
	}
	// The proof is printed as JSON with and without --json.
	_, err = c.out.Write(append(data, '\n'))
	return 0, err
}

func (c *command) logVerifyConsistency(_ context.Context, args []string) (int, error) {
	f := flags("log verify-consistency")
	oldPath := f.String("old", "", "Older signed checkpoint `file`.")
	newPath := f.String("new", "", "Newer signed checkpoint `file`.")
	proofPath := f.String("proof", "", "Consistency proof `file`.")
	publicPath := f.String("log-public-key", "", descLogPublic)
	origin := f.String("origin", "", descPinnedOrig)
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := refuseEmpty(f, ""); err != nil {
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
	public, name, err := logTrust(*publicPath, *origin)
	if err != nil {
		return 2, err
	}
	old, err := tlog.VerifyCheckpoint(oldWire, name, public)
	if err != nil {
		return c.proofResult("the older checkpoint is not signed by this log key")
	}
	current, err := tlog.VerifyCheckpoint(newWire, name, public)
	if err != nil {
		return c.proofResult("the newer checkpoint is not signed by this log key")
	}
	if old.Size == current.Size && old.Root != current.Root {
		// Two signed histories of one length are a fork, whatever the proof says.
		return c.proofResult("the two checkpoints have the same size but different content: the log signed two histories")
	}
	var proof tlog.ConsistencyProof
	if err := canon.Decode(proofWire, &proof); err != nil {
		if canon.Decode(proofWire, new(tlog.InclusionProof)) == nil {
			return 2, errors.New("the -proof file holds an inclusion proof; check it with 'scopex log verify-inclusion'")
		}
		return 2, errors.New("the -proof file does not hold a consistency proof")
	}
	if old.Size > current.Size {
		return 2, fmt.Errorf("the -old checkpoint (size %d) is larger than the -new one (size %d); swap them", old.Size, current.Size)
	}
	if proof.From != old.Size || proof.To != current.Size {
		return 2, fmt.Errorf("the proof covers sizes %d to %d, but the checkpoints have sizes %d and %d; make a proof with 'scopex log prove -from %d -to %d'",
			proof.From, proof.To, old.Size, current.Size, old.Size, current.Size)
	}
	if tlog.VerifyConsistency(old, current, proof) != nil {
		return c.proofResult("the proof does not show that the newer checkpoint extends the older one")
	}
	return c.proofResult("")
}

// proofResult prints the outcome of a check that ran. A problem makes it invalid.
func (c *command) proofResult(problem string) (int, error) {
	if problem == "" {
		return 0, c.output(map[string]verify.Status{"status": verify.Valid}, string(verify.Valid))
	}
	if !c.json {
		fmt.Fprintln(c.err, problem)
	}
	return 1, c.output(map[string]string{"status": string(verify.Invalid), "reason": problem}, string(verify.Invalid))
}

func (c *command) logVerifyInclusion(_ context.Context, args []string) (int, error) {
	f := flags("log verify-inclusion")
	checkpointPath := f.String("checkpoint", "", "Signed checkpoint `file`. Its size must be the size that the proof was made for. Required.")
	entryPath := f.String("entry", "", "Log entry `file`: from log prove -entry-out, or as scopexd serves it at /v1/log/entries/N. Required.")
	proofPath := f.String("proof", "", "Inclusion proof `file`. Required.")
	publicPath := f.String("log-public-key", "", descLogPublic+" Required.")
	origin := f.String("origin", "", descPinnedOrig)
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := refuseEmpty(f, ""); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "checkpoint", "entry", "proof", "log-public-key"); err != nil {
		return 2, err
	}
	signed, err := readFile(*checkpointPath, tlog.MaxCheckpointBytes)
	if err != nil {
		return 2, err
	}
	leaf, err := readFile(*entryPath, canon.MaxJSONBytes)
	if err != nil {
		return 2, err
	}
	proofWire, err := readFile(*proofPath, 8<<10)
	if err != nil {
		return 2, err
	}
	public, name, err := logTrust(*publicPath, *origin)
	if err != nil {
		return 2, err
	}
	entry, err := tlog.DecodeEntry(bytes.TrimSpace(leaf))
	if err != nil {
		return 2, errors.New("the -entry file does not hold a log entry in its exact form")
	}
	var proof tlog.InclusionProof
	if err := canon.Decode(proofWire, &proof); err != nil {
		if canon.Decode(proofWire, new(tlog.ConsistencyProof)) == nil {
			return 2, errors.New("the -proof file holds a consistency proof; check it with 'scopex log verify-consistency'")
		}
		return 2, errors.New("the -proof file does not hold an inclusion proof")
	}
	head, err := tlog.VerifyCheckpoint(signed, name, public)
	if err != nil {
		return c.proofResult("the checkpoint is not signed by this log key")
	}
	if proof.Index < 0 || proof.Index >= head.Size {
		return 2, fmt.Errorf("the proof is for entry %d, but the checkpoint covers only the first %d entries", proof.Index, head.Size)
	}
	if tlog.VerifyInclusion(head, entry, proof) != nil {
		return c.proofResult(fmt.Sprintf("the proof does not show this entry in the tree of size %d; it must have been made for exactly that size", head.Size))
	}
	return c.proofResult("")
}

// auditNotes is how often a long audit says how far it is.
const auditNotes = 5 * time.Second

func (c *command) logAudit(ctx context.Context, args []string) (int, error) {
	f := flags("log audit")
	path := f.String("db", localDatabase, descDBExisting)
	privatePath := f.String("log-key", "", descLogKey+" Required.")
	origin := f.String("origin", "", "Expected log origin. Default: the name of the log key. It must match that name.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := refuseEmpty(f, ""); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "log-key"); err != nil {
		return 2, err
	}
	if *origin == "" {
		name, err := logKeyName(*privatePath)
		if err != nil {
			return 2, err
		}
		*origin = name
	}
	signer, err := logSigner(*privatePath, *origin)
	if err != nil {
		return 2, err
	}
	db, err := openExisting(ctx, *path)
	if err != nil {
		return 2, err
	}
	defer db.Close()
	// An older copy of the database is consistent with itself. The record of the
	// last published head is read before the snapshot of the log exists, so a log
	// that scopexd continues meanwhile is never taken for an older one.
	err = db.View(ctx, func(r store.Reader) error { return logsign.HighWaterFor(*path).Check(r, signer.Origin()) })
	if err == nil {
		last := time.Now()
		err = logsign.Audit(ctx, db, signer, func(done, total int64) {
			if !c.json && time.Since(last) >= auditNotes {
				last = time.Now()
				fmt.Fprintf(c.err, "checked %d of %d entries\n", done, total)
			}
		})
	}
	switch {
	case err == nil:
		return c.proofResult("")
	case errors.Is(err, store.ErrNotFound):
		return 2, errors.New("the log has no checkpoint to compare with; run 'scopex log checkpoint' first")
	case errors.Is(err, logsign.ErrHeadMismatch), errors.Is(err, logsign.ErrKeyMismatch),
		errors.Is(err, logsign.ErrRolledBack), errors.Is(err, store.ErrInconsistent):
		return c.proofResult(err.Error())
	}
	return 2, err
}

// logKeyName reads the origin that a private log key was made for.
func logKeyName(path string) (string, error) {
	private, err := privateBytes(path)
	if err != nil {
		return "", err
	}
	public, err := tlog.VerifierKey(strings.TrimSpace(string(private)))
	if err != nil {
		return "", err
	}
	verifier, err := note.NewVerifier(public)
	if err != nil {
		return "", errors.New("invalid log signing key")
	}
	return verifier.Name(), nil
}

func init() {
	addHelp(map[string]cmdHelp{
		"log checkpoint": {
			summary: "Sign a checkpoint of the log. If the log has not grown, the saved checkpoint is given again, " +
				"with its witness cosignatures and Bitcoin timestamp kept. The database must already exist." + oneWriter,
			output: "Without -out, the signed checkpoint itself is printed on standard output. It has several lines.\n" +
				"With -out, the checkpoint is written to the file and standard output carries only the " +
				"summary 'checkpoint saved at size N', where N is the tree size.\n" +
				"With --json the size and the checkpoint text are printed as JSON in both cases.",
		},
		"log prove": {
			summary: "Produce an inclusion proof (-index) or a consistency proof (-from) for the log. " +
				"Give exactly one of -index and -from.",
			output: "The proof is always printed in full on standard output, as one line of JSON.\n" +
				"With -out the same proof is also written to the file; nothing on standard output is " +
				"shortened or replaced by a summary.\n" +
				"Without -to, standard error names the checkpoint size used and says if newer entries have no checkpoint yet.",
		},
		"log verify-consistency": {
			summary: "Check that a newer signed checkpoint extends an older one, using a consistency proof.",
			output:  proofOutput,
		},
		"log verify-inclusion": {
			summary: "Check that a log entry is in the log that a signed checkpoint covers, using an inclusion proof.",
			output:  proofOutput,
		},
		"log audit": {
			summary: "Check the database of a log against its newest signed checkpoint: every entry, every tree hash, every saved checkpoint, " +
				"and the tables that say which key or grant was revoked. Nothing is changed, and scopexd may keep running.\n" +
				"Not covered: identity evidence and older checkpoints that were deleted, witness cosignatures and Bitcoin timestamps, " +
				"the signatures of passkeys on stored grants, and the accounts, drafts and settings of scopexd.",
			output: "Final outcome: the word valid or invalid on standard output. The exit status is 0 for valid and 1 for " +
				"invalid: the database was changed outside the log, is an older copy, has entries that no checkpoint covers yet, " +
				"or belongs to another log key. Standard error says which. Status 2 means the check could not run, and the reason is on standard error.\n" +
				"A long check says on standard error how far it is.\n" +
				"With --json the word, and the reason for invalid, are printed as JSON.",
		},
	})
}

const proofOutput = "Final outcome: the word valid or invalid on standard output. The exit status is 0 for valid " +
	"and 1 for invalid: a signature or a hash is wrong, and standard error says which. Status 2 means the check " +
	"could not run, for example because the proof is for other sizes: the reason is on standard error.\n" +
	"With --json the word, and the reason for invalid, are printed as JSON."
