// Package canon supplies the RFC 8785 representation used for signatures and log leaves.
package canon

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"io"
	"math"
	"strconv"
)

// MaxJSONBytes bounds a single wire document before it is parsed.
const MaxJSONBytes = 8 << 20

const (
	// MaxArray bounds every array of a document that Decode reads. An element of
	// two bytes can become a struct of hundreds, so the size of the input alone
	// does not bound the memory. The largest lists are those of a monitor's state.
	MaxArray = 1 << 16
	// MaxShortArray is the bound for documents that anybody can send, such as a
	// bundle. Their longest valid lists have 500 elements.
	MaxShortArray = 4096
)

// Digest is a SHA-256 digest. JSON represents it as canonical padded base64.
type Digest [sha256.Size]byte

// Sum returns the SHA-256 digest of data.
func Sum(data []byte) Digest {
	return sha256.Sum256(data)
}

// JSON validates and canonicalises a single RFC 8785 JSON value.
func JSON(data []byte) ([]byte, error) {
	if err := validate(data, math.MaxInt64); err != nil {
		return nil, err
	}
	value := jsontext.Value(data).Clone()
	if err := value.Canonicalize(); err != nil {
		return nil, errors.New("invalid JSON")
	}
	return value, nil
}

// Marshal encodes a Go value as RFC 8785 JSON.
func Marshal(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, errors.New("cannot encode JSON value")
	}
	return JSON(data)
}

// Decode reads one JSON value, rejecting ambiguous syntax and unknown struct members.
// It deliberately suppresses input snippets in errors.
func Decode(data []byte, dst any) error {
	return DecodeWithLimit(data, dst, MaxArray)
}

// DecodeWithLimit is Decode for a document whose arrays have at most maxArray
// elements. It counts them before it builds anything.
func DecodeWithLimit(data []byte, dst any, maxArray int64) error {
	if err := validate(data, maxArray); err != nil {
		return err
	}
	if err := json.Unmarshal(data, dst, json.RejectUnknownMembers(true)); err != nil {
		return errors.New("JSON does not match schema")
	}
	return nil
}

// validate also rejects out-of-range numbers, which jsontext otherwise saturates
// during canonicalisation. Token decoding rejects duplicate names and invalid Unicode.
func validate(data []byte, maxArray int64) error {
	if len(data) > MaxJSONBytes {
		return errors.New("JSON exceeds size limit")
	}
	decoder := jsontext.NewDecoder(bytes.NewReader(data))
	started := false
	for {
		token, err := decoder.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil || decoder.StackDepth() > 64 {
			return errors.New("invalid or overly nested JSON")
		}
		if kind, length := decoder.StackIndex(decoder.StackDepth()); kind == '[' && length > maxArray {
			return errors.New("JSON array has too many elements")
		}
		if token.Kind() == '0' {
			if _, err := strconv.ParseFloat(token.String(), 64); err != nil {
				return errors.New("JSON number outside binary64 range")
			}
		}
		started = true
		if decoder.StackDepth() == 0 {
			if decoder.PeekKind() != 0 {
				return errors.New("multiple JSON values")
			}
			// PeekKind also returns zero on a syntax error. Read it on the next pass.
		}
	}
	if !started {
		return errors.New("empty JSON")
	}
	return nil
}
