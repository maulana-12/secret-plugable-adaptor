package cli

import (
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

func TestParseConfig_DefaultsAndRawAdaptorConfigs(t *testing.T) {
	rawJSON := `{
		"default": "gsm",
		"adaptors": {
			"gsm":   { "type": "gsm", "project": "my-proj", "notify_port": 8081 },
			"vault": { "type": "hashivault", "addr": "https://vault.internal:8200", "mount": "secret" }
		}
	}`

	cfg, err := ParseConfig([]byte(rawJSON))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}

	if cfg.Default != "gsm" {
		t.Fatalf("Default = %q, want %q", cfg.Default, "gsm")
	}
	if cfg.PollInterval.Std() != DefaultPollInterval {
		t.Fatalf("PollInterval = %v, want %v", cfg.PollInterval.Std(), DefaultPollInterval)
	}
	if cfg.Rotate.Length != DefaultRotateLength || cfg.Rotate.Format != DefaultRotateFormat {
		t.Fatalf("Rotate = %+v, want length=%d format=%q", cfg.Rotate, DefaultRotateLength, DefaultRotateFormat)
	}
	wantGlobal := DefaultTransitionRule()
	if cfg.Transition != wantGlobal {
		t.Fatalf("Transition = %+v, want %+v", cfg.Transition, wantGlobal)
	}
	if got := cfg.OrderedAdaptorNames(); len(got) != 2 || got[0] != "gsm" || got[1] != "vault" {
		t.Fatalf("OrderedAdaptorNames = %v, want [gsm vault]", got)
	}

	gsm, ok := cfg.Adaptors["gsm"]
	if !ok {
		t.Fatal("missing gsm adaptor")
	}
	if gsm.Name != "gsm" || gsm.Type != "gsm" {
		t.Fatalf("gsm metadata = %+v", gsm)
	}
	var gsmPayload struct {
		Type       string `json:"type"`
		Project    string `json:"project"`
		NotifyPort int    `json:"notify_port"`
	}
	if err := json.Unmarshal(gsm.Raw, &gsmPayload); err != nil {
		t.Fatalf("unmarshal gsm.Raw: %v", err)
	}
	if gsmPayload.Project != "my-proj" || gsmPayload.NotifyPort != 8081 {
		t.Fatalf("gsmPayload = %+v, want project=my-proj notify_port=8081", gsmPayload)
	}

	vault, ok := cfg.Adaptors["vault"]
	if !ok {
		t.Fatal("missing vault adaptor")
	}
	var vaultPayload struct {
		Addr  string `json:"addr"`
		Mount string `json:"mount"`
	}
	if err := json.Unmarshal(vault.Raw, &vaultPayload); err != nil {
		t.Fatalf("unmarshal vault.Raw: %v", err)
	}
	if vaultPayload.Addr != "https://vault.internal:8200" || vaultPayload.Mount != "secret" {
		t.Fatalf("vaultPayload = %+v", vaultPayload)
	}
}

func TestConfig_TransitionPrecedence_RefOverAdaptorOverGlobal(t *testing.T) {
	rawJSON := `{
		"default": "gsm",
		"poll_interval": "2m",
		"rotate": { "length": 64, "format": "hex" },
		"transition": "duration 48h",
		"adaptor_transitions": {
			"vault": { "mode": "duration", "duration": "6h" }
		},
		"ref_transitions": {
			"vault:db/password": "immediate",
			"ephemeral/token": "immediate"
		},
		"adaptors": {
			"gsm":   { "type": "gsm", "transition": "12h" },
			"vault": { "type": "hashivault" },
			"plain": { "type": "custom" }
		}
	}`

	cfg, err := ParseConfig([]byte(rawJSON))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}

	if cfg.PollInterval.Std() != 2*time.Minute {
		t.Fatalf("PollInterval = %v, want 2m", cfg.PollInterval.Std())
	}
	if cfg.Rotate.Length != 64 || cfg.Rotate.Format != "hex" {
		t.Fatalf("Rotate = %+v, want 64/hex", cfg.Rotate)
	}

	tests := []struct {
		name string
		ref  secret.Ref
		want secret.TransitionPolicy
	}{
		{
			name: "global fallback for adaptor without override",
			ref:  secret.Ref{Adaptor: "plain", Key: "api/key"},
			want: secret.TransitionPolicy{Mode: secret.TransitionDuration, Duration: 48 * time.Hour},
		},
		{
			name: "inline adaptor transition overrides global",
			ref:  secret.Ref{Adaptor: "gsm", Key: "api/key"},
			want: secret.TransitionPolicy{Mode: secret.TransitionDuration, Duration: 12 * time.Hour},
		},
		{
			name: "empty adaptor resolves to default adaptor (gsm)",
			ref:  secret.Ref{Key: "api/key"},
			want: secret.TransitionPolicy{Mode: secret.TransitionDuration, Duration: 12 * time.Hour},
		},
		{
			name: "top-level adaptor_transitions overrides global",
			ref:  secret.Ref{Adaptor: "vault", Key: "tls/cert"},
			want: secret.TransitionPolicy{Mode: secret.TransitionDuration, Duration: 6 * time.Hour},
		},
		{
			name: "qualified ref transition overrides adaptor transition",
			ref:  secret.Ref{Adaptor: "vault", Key: "db/password"},
			want: secret.TransitionPolicy{Mode: secret.TransitionImmediate},
		},
		{
			name: "unqualified ref transition applies to default adaptor",
			ref:  secret.Ref{Key: "ephemeral/token"},
			want: secret.TransitionPolicy{Mode: secret.TransitionImmediate},
		},
		{
			name: "unqualified ref transition applies when default adaptor named explicitly",
			ref:  secret.Ref{Adaptor: "gsm", Key: "ephemeral/token"},
			want: secret.TransitionPolicy{Mode: secret.TransitionImmediate},
		},
		{
			name: "unqualified ref transition does not override non-default adaptor",
			ref:  secret.Ref{Adaptor: "vault", Key: "ephemeral/token"},
			want: secret.TransitionPolicy{Mode: secret.TransitionDuration, Duration: 6 * time.Hour},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := cfg.TransitionFor(tc.ref)
			if got != tc.want {
				t.Fatalf("TransitionFor(%+v) = %+v, want %+v", tc.ref, got, tc.want)
			}
		})
	}
}

func TestConfig_PlaintextRefsAndRefPolicyFor(t *testing.T) {
	rawJSON := `{
		"default": "gsm",
		"plaintext_refs": [
			"legacy/shared-key",
			"vault:interop/token",
			"legacy/shared-key"
		],
		"ref_transitions": {
			"vault:interop/token": "immediate"
		},
		"adaptors": {
			"gsm":   { "type": "gsm" },
			"vault": { "type": "hashivault" }
		}
	}`

	cfg, err := ParseConfig([]byte(rawJSON))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}

	if len(cfg.PlaintextRefs) != 2 {
		t.Fatalf("PlaintextRefs deduplicated len = %d, want 2 (%v)", len(cfg.PlaintextRefs), cfg.PlaintextRefs)
	}

	if cfg.IsPlaintextRef(secret.Ref{Adaptor: "gsm", Key: "db/password"}) || cfg.IsPlaintextRef(secret.Ref{Key: "db/password"}) {
		t.Fatal("expected unlisted ref to default to envelope-on (false)")
	}
	if !cfg.IsPlaintextRef(secret.Ref{Key: "legacy/shared-key"}) {
		t.Fatal("expected empty adaptor to match default unqualified plaintext ref")
	}
	if !cfg.IsPlaintextRef(secret.Ref{Adaptor: "gsm", Key: "legacy/shared-key"}) {
		t.Fatal("expected explicit default adaptor to match unqualified plaintext ref")
	}
	if cfg.IsPlaintextRef(secret.Ref{Adaptor: "vault", Key: "legacy/shared-key"}) {
		t.Fatal("did not expect non-default adaptor to match unqualified plaintext ref")
	}

	pol := cfg.RefPolicyFor(secret.Ref{Adaptor: "vault", Key: "interop/token"})
	if !pol.Plaintext || pol.Transition.Mode != secret.TransitionImmediate {
		t.Fatalf("RefPolicyFor(vault:interop/token) = %+v, want Plaintext=true Immediate", pol)
	}
}

func TestConfig_ParseRefAndResolveAdaptor(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{
		"default": "gsm",
		"adaptors": {
			"gsm": {"type": "gsm"},
			"vault": {"type": "hashivault"}
		}
	}`))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}

	r1, err := cfg.ParseRef("db/password")
	if err != nil || r1 != (secret.Ref{Adaptor: "gsm", Key: "db/password"}) {
		t.Fatalf("ParseRef(db/password) = %+v, err=%v", r1, err)
	}

	r2, err := cfg.ParseRef("vault:api/token@v3")
	if err != nil || r2 != (secret.Ref{Adaptor: "vault", Key: "api/token", Version: "v3"}) {
		t.Fatalf("ParseRef(vault:api/token@v3) = %+v, err=%v", r2, err)
	}

	for _, bad := range []string{"", "vault:", ":key", "vault:key@", "vault:@v1"} {
		if _, err := cfg.ParseRef(bad); !errors.Is(err, ErrInvalidRef) {
			t.Fatalf("ParseRef(%q) error = %v, want ErrInvalidRef", bad, err)
		}
	}

	noDefaultCfg, err := ParseConfig([]byte(`{"adaptors":{"gsm":{"type":"gsm"}}}`))
	if err != nil {
		t.Fatalf("ParseConfig noDefault: %v", err)
	}
	if _, err := noDefaultCfg.ResolveAdaptor(""); !errors.Is(err, secret.ErrNoDefaultAdaptor) {
		t.Fatalf("ResolveAdaptor(\"\") = %v, want secret.ErrNoDefaultAdaptor", err)
	}
	if got, err := noDefaultCfg.ResolveAdaptor("gsm"); err != nil || got != "gsm" {
		t.Fatalf("ResolveAdaptor(\"gsm\") = %q, %v", got, err)
	}
}

func TestLoadConfig_FromFileAndZeroEnvASTGuard(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	content := `{
		"default": "local",
		"max_locked_bytes": 1048576,
		"cache_ttl": "10m",
		"cache_max_entries": 256,
		"adaptors": {
			"local": { "type": "memory" }
		}
	}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.MaxLockedBytes != 1048576 || cfg.CacheTTL.Std() != 10*time.Minute || cfg.CacheMaxEntries != 256 {
		t.Fatalf("unexpected cache/ram limits: %+v", cfg)
	}

	// AST guard: verify cli/config.go never calls os.Getenv or os.LookupEnv.
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "config.go", nil, 0)
	if err != nil {
		t.Fatalf("parser.ParseFile(config.go): %v", err)
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok || ident.Name != "os" {
			return true
		}
		if sel.Sel.Name == "Getenv" || sel.Sel.Name == "LookupEnv" || sel.Sel.Name == "Environ" {
			t.Fatalf("security violation: cli/config.go calls os.%s", sel.Sel.Name)
		}
		return true
	})
}

func TestParseConfig_FailClosedValidation(t *testing.T) {
	invalidCases := []struct {
		name    string
		payload string
		wantErr error
	}{
		{
			name:    "empty input",
			payload: "   ",
			wantErr: ErrEmptyConfig,
		},
		{
			name:    "unknown top-level field fails closed",
			payload: `{"unknown_field": true}`,
			wantErr: ErrInvalidConfig,
		},
		{
			name:    "trailing json object rejected",
			payload: `{"default":""}{"default":""}`,
			wantErr: ErrInvalidConfig,
		},
		{
			name:    "default adaptor missing from adaptors map",
			payload: `{"default":"gsm","adaptors":{"vault":{"type":"hashivault"}}}`,
			wantErr: ErrDefaultAdaptorNotFound,
		},
		{
			name:    "adaptor missing type",
			payload: `{"adaptors":{"gsm":{"project":"my-proj"}}}`,
			wantErr: ErrMissingAdaptorType,
		},
		{
			name:    "negative poll_interval",
			payload: `{"poll_interval":"-5s"}`,
			wantErr: ErrInvalidConfig,
		},
		{
			name:    "unsupported rotate format",
			payload: `{"rotate":{"length":32,"format":"yaml"}}`,
			wantErr: ErrInvalidRotateConfig,
		},
		{
			name:    "negative rotate length",
			payload: `{"rotate":{"length":-1}}`,
			wantErr: ErrInvalidRotateConfig,
		},
		{
			name:    "immediate transition with non-zero duration",
			payload: `{"transition":{"mode":"immediate","duration":"1h"}}`,
			wantErr: ErrInvalidTransition,
		},
		{
			name:    "duration transition with zero duration",
			payload: `{"transition":{"mode":"duration"}}`,
			wantErr: ErrInvalidTransition,
		},
		{
			name:    "adaptor_transitions referencing undefined adaptor",
			payload: `{"adaptor_transitions":{"missing":"immediate"}}`,
			wantErr: ErrUnknownAdaptorRef,
		},
		{
			name:    "duplicate adaptor transition in inline and top-level map",
			payload: `{"adaptor_transitions":{"gsm":"immediate"},"adaptors":{"gsm":{"type":"gsm","transition":"2h"}}}`,
			wantErr: ErrInvalidTransition,
		},
		{
			name:    "malformed qualified plaintext_refs entry",
			payload: `{"plaintext_refs":["gsm:"]}`,
			wantErr: ErrInvalidPlaintextRef,
		},
		{
			name:    "empty ref_transitions key",
			payload: `{"ref_transitions":{"":"immediate"}}`,
			wantErr: ErrInvalidTransition,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tc.payload))
			if err == nil {
				t.Fatalf("expected error %v, got nil", tc.wantErr)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseConfig error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}
