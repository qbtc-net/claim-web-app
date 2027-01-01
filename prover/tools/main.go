// Command tools tests the Rust prover against the code the chain runs:
//
//	tools claim  -out claim.json                                   a signed sample claim
//	tools verify -vk verifying.key -claim claim.json -proof p.bin  check a proof with the chain's verifier
//	tools solve  -ccs circuit.cs -claim claim.json -out lro.bin    gnark's own solution, for the solver test
package main

import (
	"fmt"
	"os"
)

func main() {
	cmds := map[string]func([]string) error{"claim": claim, "verify": verify, "solve": solve}
	if len(os.Args) < 2 || cmds[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "usage: tools claim|verify|solve [flags]")
		os.Exit(2)
	}
	if err := cmds[os.Args[1]](os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
