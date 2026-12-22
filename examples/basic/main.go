// Command basic demonstrates the M7 Secret Plugable Adaptor wiring:
// Hub owns key sealing, generation, and lifecycle; BE communicates
// exclusively with the module adaptor through OpCall + WatchResult.
package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/adaptortest"
	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// staticKeyProvider supplies a 32-byte ephemeral master key for the demo.
type staticKeyProvider struct {
	id  string
	key []byte
}

func (p *staticKeyProvider) KeyID() string { return p.id }
func (p *staticKeyProvider) Load(_ context.Context) (*secret.Buffer, error) {
	return secret.NewBuffer(append([]byte(nil), p.key...))
}

// reportModule is a module adaptor: the sole gateway between BE and Hub.
type reportModule struct {
	runner secret.OpRunner
}

func (m *reportModule) Name() string { return "report" }
func (m *reportModule) Ref() secret.Ref {
	return secret.Ref{Adaptor: "memory", Key: "db/password"}
}
func (m *reportModule) SecretSpec() secret.SecretSpec {
	return secret.SecretSpec{EntropyBits: 256, Format: secret.SecretFormatBase64URL}
}
func (m *reportModule) Lifecycle() secret.LifecyclePolicy {
	return secret.LifecyclePolicy{MaxKeep: 2, TTL: 24 * time.Hour, GraceTTL: time.Hour}
}

// Execute is called by BE; the module delegates to its exclusive OpRunner.
func (m *reportModule) Execute(call *secret.OpCall) error {
	return m.runner.Exec(call)
}

func (m *reportModule) Run(_ context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
	if plain == nil || plain.IsDestroyed() {
		return nil, secret.ErrBufferDestroyed
	}
	length := plain.Len()
	return []byte(fmt.Sprintf("%s:secret-%d-bytes", string(in), length)), nil
}

func main() {
	ctx := context.Background()
	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		log.Fatal(err)
	}
	defer clear(master)

	hub, err := secret.New(secret.WithKeyProvider(&staticKeyProvider{id: "demo-k1", key: master}))
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = hub.Close() }()

	if err := hub.Register(adaptortest.NewFakeAdaptor("memory")); err != nil {
		log.Fatal(err)
	}
	if err := hub.SetDefault("memory"); err != nil {
		log.Fatal(err)
	}

	mod := &reportModule{}
	runner, err := hub.RegisterOp(mod)
	if err != nil {
		log.Fatal(err)
	}
	mod.runner = runner

	// Initialize secret via Hub-owned lifecycle trigger.
	if err := hub.RotateNotify(ctx); err != nil {
		log.Fatal(err)
	}

	// BE communicates strictly through the module and an isolated OpCall.
	call := secret.NewOpCall(ctx, []byte("authenticated"))
	if err := mod.Execute(call); err != nil {
		log.Fatal(err)
	}
	call.WatchResult(func(res secret.OpResult, err error) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("version=%s out=%s\n", res.SecretVersion, string(res.Out))
	})
}
