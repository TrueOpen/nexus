package main

import (
	"fmt"
	"regexp"
)

// testChainID matches the chains without real value. As in the chain's own mainnet guard, any other
// name counts as mainnet.
var testChainID = regexp.MustCompile(`^trueopen-(testnet|devnet|localnet|e2e|test)-[a-z0-9._-]+$`)

// checkSDKEnvelope refuses a mainnet configuration that answers requests without a signed SDK
// envelope. It reads the plain form the templates use, and refuses a mainnet file written otherwise.
func checkSDKEnvelope(tmpl []byte) error {
	if id := setting(tmpl, "chain", "chain_id"); testChainID.MatchString(id) {
		return nil
	} else if got := setting(tmpl, "ingress", "require_sdk_envelope"); got != "true" {
		return fmt.Errorf("nexus.yaml.tmpl: ingress.require_sdk_envelope is %q; chain %q is not a test chain and needs true", got, id)
	}
	return nil
}

var (
	topLevelKey  = regexp.MustCompile(`(?m)^[^\s#].*$`)
	trailingNote = regexp.MustCompile(`\s+#.*$`)
)

// setting returns the value of a key two spaces deep in a top-level section, or "" unless both the
// section and the key occur exactly once.
func setting(tmpl []byte, section, key string) string {
	var body []byte
	found := 0
	starts := topLevelKey.FindAllIndex(tmpl, -1)
	for i, at := range starts {
		if string(trailingNote.ReplaceAll(tmpl[at[0]:at[1]], nil)) != section+":" {
			continue
		}
		found++
		end := len(tmpl)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		body = tmpl[at[1]:end]
	}
	values := regexp.MustCompile(`(?m)^  `+regexp.QuoteMeta(key)+`:[ \t]*(.*?)[ \t]*$`).FindAllSubmatch(body, -1)
	if found != 1 || len(values) != 1 {
		return ""
	}
	return string(trailingNote.ReplaceAll(values[0][1], nil))
}
