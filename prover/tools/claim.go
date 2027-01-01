package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	fcs "github.com/consensys/gnark/frontend/cs"
	_ "github.com/consensys/gnark/std"

	cs "github.com/consensys/gnark/constraint/bn254"

	"github.com/btcq-org/qbtc/x/qbtc/zk"
	"github.com/btcq-org/qbtc/x/qbtc/zk/zktest"
)

// Claim is a signed claim: what the prover needs (hex, big endian) and what the
// chain's verifier needs.
type Claim struct {
	ChainID        string `json:"chain_id"`
	BitcoinAddress string `json:"bitcoin_address"`
	QBTCAddress    string `json:"qbtc_address"`
	Referrer       string `json:"referrer"`

	MessageHash string `json:"message_hash"`
	SignatureR  string `json:"signature_r"`
	SignatureS  string `json:"signature_s"`
	PublicKeyX  string `json:"public_key_x"`
	PublicKeyY  string `json:"public_key_y"`
}

func hex32(v *big.Int) string { return hex.EncodeToString(v.FillBytes(make([]byte, 32))) }

func claim(args []string) error {
	fs := flag.NewFlagSet("claim", flag.ExitOnError)
	outPath := fs.String("out", "claim.json", "output")
	seed := fs.String("key", "", "private key, 32 bytes hex (default: random)")
	p2pkh := fs.Bool("p2pkh", false, "claim a P2PKH address instead of P2WPKH")
	_ = fs.Parse(args)

	priv, err := btcec.NewPrivateKey()
	if err != nil {
		return err
	}
	if *seed != "" {
		b, err := hex.DecodeString(*seed)
		if err != nil {
			return err
		}
		priv, _ = btcec.PrivKeyFromBytes(b)
	}
	c := Claim{ChainID: "qbtc-bench-1", BitcoinAddress: zktest.P2WPKHAddress(priv.PubKey()), QBTCAddress: "qbtc1benchdestination"}
	if *p2pkh {
		c.BitcoinAddress = zktest.P2PKHAddress(priv.PubKey())
	}
	params, _, err := zktest.SignClaim(priv, c.ChainID, c.BitcoinAddress, c.QBTCAddress, c.Referrer)
	if err != nil {
		return err
	}
	c.MessageHash = hex.EncodeToString(params.MessageHash[:])
	c.SignatureR, c.SignatureS = hex32(params.SignatureR), hex32(params.SignatureS)
	c.PublicKeyX, c.PublicKeyY = hex32(params.PublicKeyX), hex32(params.PublicKeyY)
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(*outPath, append(b, '\n'), 0o600)
}

func readClaim(path string) (*Claim, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Claim
	return &c, json.Unmarshal(b, &c)
}

func (c *Claim) pubKeyHash() ([32]byte, error) {
	x, err1 := hex.DecodeString(c.PublicKeyX)
	y, err2 := hex.DecodeString(c.PublicKeyY)
	if err := errors.Join(err1, err2); err != nil {
		return [32]byte{}, err
	}
	pub, err := btcec.ParsePubKey(append(append([]byte{4}, x...), y...))
	if err != nil {
		return [32]byte{}, err
	}
	return zk.PubKeyHashSHA256(pub.SerializeCompressed())
}

// verify runs the verifier the chain runs on MsgClaimWithProof.
func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	vkPath := fs.String("vk", "", "gnark verifying key")
	claimPath := fs.String("claim", "claim.json", "claim")
	proofPath := fs.String("proof", "proof.bin", "proof")
	_ = fs.Parse(args)

	c, err := readClaim(*claimPath)
	if err != nil {
		return err
	}
	vk, err := os.ReadFile(*vkPath)
	if err != nil {
		return err
	}
	proof, err := os.ReadFile(*proofPath)
	if err != nil {
		return err
	}
	v, err := zk.NewVerifierFromBytes(vk)
	if err != nil {
		return err
	}
	pkh, err := c.pubKeyHash()
	if err != nil {
		return err
	}
	params := zk.VerificationParams{ChainID: c.ChainID, BitcoinAddress: c.BitcoinAddress, QBTCAddress: c.QBTCAddress, Referrer: c.Referrer, PubKeyHashSHA256: pkh}
	t := time.Now()
	if err := v.VerifyProof(proof, params); err != nil {
		return err
	}
	took := time.Since(t)
	// A proof for another destination must fail, or this check proves nothing.
	params.QBTCAddress += "x"
	if v.VerifyProof(proof, params) == nil {
		return errors.New("verifier accepted the proof for another destination")
	}
	fmt.Printf("OK: %d-byte proof accepted by zk.Verifier in %s, rejected for another destination\n", len(proof), took.Round(time.Microsecond))
	// what `qbtcd genesis validate` requires of the chain's key
	key, err := zk.DeserializeVerifyingKey(vk)
	if err != nil {
		return err
	}
	if err := zk.ValidateClaimVerifyingKey(key); err != nil {
		fmt.Println("verifying key: NOT fit for production:", err)
	} else {
		fmt.Println("verifying key: from the Hermez ceremony, accepted by genesis validation")
	}
	return nil
}

func readCS(path string) (*cs.SparseR1CS, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var s cs.SparseR1CS
	if _, err := s.ReadFrom(bufio.NewReaderSize(f, 1<<20)); err != nil {
		return nil, fmt.Errorf("read constraint system: %w", err)
	}
	return &s, nil
}

func solve(args []string) error {
	fs := flag.NewFlagSet("solve", flag.ExitOnError)
	ccsPath := fs.String("ccs", "", "gnark constraint system")
	claimPath := fs.String("claim", "claim.json", "claim")
	outPath := fs.String("out", "lro.bin", "output: L, R, O as Montgomery little-endian words")
	_ = fs.Parse(args)

	c, err := readClaim(*claimPath)
	if err != nil {
		return err
	}
	s, err := readCS(*ccsPath)
	if err != nil {
		return err
	}
	limbs := func(h string) []frontend.Variable {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			panic("bad hex field")
		}
		out := make([]frontend.Variable, 4)
		for i := range 4 {
			out[i] = binary.BigEndian.Uint64(b[24-8*i:])
		}
		return out
	}
	var a zk.BTCPubKeyOwnershipCircuit
	a.SignatureR.Limbs, a.SignatureS.Limbs = limbs(c.SignatureR), limbs(c.SignatureS)
	a.PublicKeyX.Limbs, a.PublicKeyY.Limbs = limbs(c.PublicKeyX), limbs(c.PublicKeyY)
	digest, err := hex.DecodeString(c.MessageHash)
	if err != nil {
		return err
	}
	pkh, err := c.pubKeyHash()
	if err != nil {
		return err
	}
	for i := range 32 {
		a.MessageHash[i], a.PubKeyHashSHA256[i] = digest[i], pkh[i]
	}
	w, err := frontend.NewWitness(&a, ecc.BN254.ScalarField())
	if err != nil {
		return err
	}
	// The commitment is randomised; the Rust test uses the same fixed value.
	fixed := func(_ *big.Int, _, out []*big.Int) error {
		out[0].SetUint64(123456789)
		return nil
	}
	t := time.Now()
	sol, err := s.Solve(w, solver.OverrideHint(solver.GetHintID(fcs.Bsb22CommitmentComputePlaceholder), fixed))
	if err != nil {
		return err
	}
	fmt.Println("gnark solver:", time.Since(t).Round(time.Millisecond))
	lro := sol.(*cs.SparseR1CSSolution)
	var buf bytes.Buffer
	for _, v := range []fr.Vector{lro.L, lro.R, lro.O} {
		for _, e := range v {
			for _, x := range e {
				buf.Write(binary.LittleEndian.AppendUint64(nil, x))
			}
		}
	}
	return os.WriteFile(*outPath, buf.Bytes(), 0o600)
}
