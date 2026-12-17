package cli

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// getPlaintextNote explains the double confirmation required for raw
// plaintext output (DEC-20261217-090607).
const getPlaintextNote = "raw plaintext output requires the ref to be declared break-glass in config plaintext_refs AND the --allow-plaintext flag"

// cliRefIsPlaintextPolicy reports whether ref is covered by the config's
// explicit break-glass plaintext_refs declaration (never env). Mirrors the
// Hub's matching rule: an empty declared adaptor covers the default adaptor.
func cliRefIsPlaintextPolicy(cfg Config, ref secret.Ref, defaultAdaptor string) bool {
	for _, raw := range cfg.PlaintextRefs {
		declared, err := cfg.ParseRef(raw)
		if err != nil {
			continue
		}
		if declared.Key != ref.Key {
			continue
		}
		adaptor := ref.Adaptor
		if adaptor == "" {
			adaptor = defaultAdaptor
		}
		if declared.Adaptor == "" || declared.Adaptor == adaptor {
			return true
		}
	}
	return false
}

// writeGetOutput writes blob (optionally base64-encoded) to w. Base64 keeps
// the bytes safe for pipes, logs, and transport.
func writeGetOutput(w io.Writer, blob []byte, base64Out bool) error {
	if !base64Out {
		_, err := w.Write(blob)
		return err
	}
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(blob)))
	base64.StdEncoding.Encode(encoded, blob)
	_, err := w.Write(encoded)
	return err
}

// runGet implements the `get` subcommand: fetch the stored value for a Ref
// and write it out without ever opening the envelope.
//
//   - Default mode prints the opaque ciphertext envelope (hub.Envelope):
//     zero-plaintext by construction, suitable for inspection, backup, and
//     migration (paired with relay).
//   - Raw plaintext output is refused unless the ref is declared break-glass
//     in config plaintext_refs AND --allow-plaintext is passed (double
//     confirmation): for such refs the backend value may be raw plaintext.
//
// Status goes to stderr so stdout stays byte-exact for piping.
func runGet(ctx context.Context, args []string, opts Options, stdout, stderr io.Writer, _ io.Reader) int {
	var refRaw, outPath string
	var allowPlaintext, base64Out bool
	cfg, ok, code := parseConfigFlag("get", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&refRaw, "ref", "", "secret reference (<key> or <adaptor>:<key>)")
		fs.BoolVar(&allowPlaintext, "allow-plaintext", false,
			"permit raw plaintext output; only valid for refs declared break-glass in config plaintext_refs")
		fs.BoolVar(&base64Out, "base64", false, "encode the output as standard base64")
		fs.StringVar(&outPath, "out", "", "write output to file (0600) instead of stdout")
	})
	if !ok {
		return code
	}

	ref, err := cfg.ParseRef(refRaw)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor get: --ref: %v\n", err)
		return ExitUsage
	}

	hub, err := buildHub(ctx, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor get: %v\n", err)
		return ExitError
	}
	defer func() { _ = hub.Close() }()

	breakGlass := cliRefIsPlaintextPolicy(cfg, ref, hub.Default())

	switch {
	case allowPlaintext && !breakGlass:
		fmt.Fprintf(stderr, "get ref=%s status=error err=%s\n", formatCLIEventRef(ref), getPlaintextNote)
		return ExitError
	case !allowPlaintext && breakGlass:
		fmt.Fprintf(stderr,
			"get ref=%s status=error err=ref is declared break-glass (backend stores raw plaintext): %s\n",
			formatCLIEventRef(ref), getPlaintextNote)
		return ExitError
	}

	blob, err := hub.Envelope(ctx, ref)
	if err != nil {
		fmt.Fprintf(stderr, "get ref=%s status=error err=%v\n", formatCLIEventRef(ref), err)
		return ExitError
	}

	var out io.Writer = stdout
	if strings.TrimSpace(outPath) != "" {
		f, ferr := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if ferr != nil {
			fmt.Fprintf(stderr, "get ref=%s status=error err=%v\n", formatCLIEventRef(ref), ferr)
			return ExitError
		}
		defer func() { _ = f.Close() }()
		out = f
	}

	if werr := writeGetOutput(out, blob, base64Out); werr != nil {
		fmt.Fprintf(stderr, "get ref=%s status=error err=%v\n", formatCLIEventRef(ref), werr)
		return ExitError
	}

	mode := "ciphertext"
	if allowPlaintext {
		mode = "plaintext"
	}
	fmt.Fprintf(stderr, "get ref=%s mode=%s status=ok\n", formatCLIEventRef(ref), mode)
	return ExitOK
}
