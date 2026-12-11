// Command aegis-verify is an independent auditor. It opens the data
// directory read-only, replays every event, re-derives the hash chain
// and Merkle root entirely from scratch, and checks them against the
// signed checkpoint using only the public key.
//
// It shares no state with the server: if the server (or anyone with
// disk access) altered history, this tool reports the exact event
// where the tamper occurred.
//
//	aegis-verify -data ./data -pubkey signing.pub          # full audit
//	aegis-verify -data ./data -pubkey signing.pub -seq 7   # prove one event's inclusion
//
// Without -pubkey the signature is only checked against the key stored in
// the checkpoint itself, which proves nothing if the whole data directory
// (keys included) was replaced. Keep a copy of signing.pub somewhere the
// server cannot write and pass it with -pubkey.
package main

import (
	"bytes"
	"crypto/ed25519"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/PrimelPJ/aegis/internal/audit"
	"github.com/PrimelPJ/aegis/internal/keys"
	"github.com/PrimelPJ/aegis/internal/merkle"
	"github.com/PrimelPJ/aegis/internal/store"
)

func main() {
	dataDir := flag.String("data", "./data", "data directory to audit")
	seq := flag.Int64("seq", -1, "if set, verify the inclusion proof for this sequence")
	pubkey := flag.String("pubkey", "", "trusted signing.pub to pin; every checkpoint must be signed by this key")
	flag.Parse()

	var pinned ed25519.PublicKey
	if *pubkey != "" {
		var err error
		if pinned, err = keys.LoadPublicFile(*pubkey); err != nil {
			fmt.Fprintf(os.Stderr, "\nRESULT: FAILED\n  cannot load -pubkey: %v\n", err)
			os.Exit(1)
		}
	}

	if err := run(*dataDir, *seq, pinned, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "\nRESULT: FAILED\n  %v\n", err)
		os.Exit(1)
	}
	fmt.Println("\nRESULT: audit log is intact and verifiable.")
}

// run audits the data directory and returns an error describing the
// first problem found. Progress lines are written to out.
// When pinned is non-nil, every checkpoint must be signed by that key.
func run(dataDir string, seq int64, pinned ed25519.PublicKey, out io.Writer) error {
	st, err := store.Open(dataDir, store.DefaultMaxSegmentSize)
	if err != nil {
		return fmt.Errorf("cannot open data: %v", err)
	}
	defer st.Close()

	events, err := st.Range(0, 0)
	if err != nil {
		return fmt.Errorf("cannot read events: %v", err)
	}
	fmt.Fprintf(out, "auditing %d events from %s\n", len(events), dataDir)

	// 1. Independent hash-chain verification.
	res := audit.VerifyChain(events)
	if !res.OK {
		return fmt.Errorf("CHAIN INTEGRITY FAILURE: %s", res.String())
	}
	fmt.Fprintf(out, "  [PASS] hash chain: %s\n", res.String())

	// 2. Every signed checkpoint: signer, signature, and Merkle root
	// recomputed from the events it covers.
	cps := st.Checkpoints()
	if len(cps) == 0 {
		fmt.Fprintln(out, "  [WARN] no signed checkpoint to compare against")
	} else if pinned == nil {
		fmt.Fprintln(out, "  [WARN] no -pubkey given: signatures are checked against the key stored in each")
		fmt.Fprintln(out, "         checkpoint, so a log rebuilt and re-signed with a new key would still pass")
	}
	for _, cp := range cps {
		if pinned != nil && !bytes.Equal(cp.PublicKey, pinned) {
			return fmt.Errorf("UNTRUSTED SIGNER: checkpoint %d is signed by %x, not the pinned key %x",
				cp.ID, cp.PublicKey, []byte(pinned))
		}
		if !bytes.Equal(cp.PublicKey, cps[0].PublicKey) {
			return fmt.Errorf("SIGNING KEY CHANGED: checkpoint %d is signed by %x, checkpoint %d by %x",
				cp.ID, cp.PublicKey, cps[0].ID, cps[0].PublicKey)
		}
		if !cp.VerifySignature() {
			return fmt.Errorf("CHECKPOINT SIGNATURE INVALID for checkpoint %d", cp.ID)
		}
		if cp.EventCount > uint64(len(events)) {
			return fmt.Errorf("LOG TRUNCATED: checkpoint %d covers %d events but the log holds only %d",
				cp.ID, cp.EventCount, len(events))
		}
		leaves := make([][]byte, 0, cp.EventCount)
		for i := uint64(0); i < cp.EventCount; i++ {
			leaves = append(leaves, events[i].Hash)
		}
		root := merkle.New(leaves).Root()
		if !bytes.Equal(root, cp.MerkleRoot) {
			return fmt.Errorf("MERKLE ROOT MISMATCH at checkpoint %d: recomputed %x, checkpoint %x",
				cp.ID, root, cp.MerkleRoot)
		}
		fmt.Fprintf(out, "  [PASS] checkpoint %d: signature valid (Ed25519), Merkle root %x\n", cp.ID, root)
	}

	// 3. Optional single-event inclusion proof.
	if seq >= 0 {
		proof, pcp, err := st.ProveInclusion(uint64(seq))
		if err != nil {
			return fmt.Errorf("inclusion proof: %v", err)
		}
		if err := proof.Verify(); err != nil {
			return fmt.Errorf("INCLUSION PROOF INVALID for seq %d: %v", seq, err)
		}
		fmt.Fprintf(out, "  [PASS] event %d proven included under checkpoint %d (root %x)\n",
			seq, pcp.ID, proof.Root)
	}
	return nil
}
