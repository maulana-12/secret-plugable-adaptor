// Command basic demonstrates the minimal Secret Plugable Adaptor wiring:
// New -> Register/RegisterOp -> SetDefault -> Execute. The plaintext is
// consumed exclusively inside the OpAdaptor scope; the example backend
// serves raw values only because the ref carries the explicit
// break-glass plaintext policy (a real deployment stores spa1 ciphertext
// and configures a KeyProvider instead).
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// inMemoryAdaptor is a minimal read-only vault adaptor stand-in. A real
// adaptor is built by the backend owner against GSM, Vault, or a custom
// manager; the contract is exactly Name + Get.
type inMemoryAdaptor struct {
	blobs map[string]string
}

func (a *inMemoryAdaptor) Name() string { return "memory" }

func (a *inMemoryAdaptor) Get(_ context.Context, ref secret.Ref) ([]byte, error) {
	value, ok := a.blobs[ref.Key]
	if !ok {
		return nil, fmt.Errorf("memory: unknown key %q", ref.Key)
	}
	return []byte(value), nil
}

// upperOp is a module adaptor: the only external code that ever sees
// plaintext, inside the hub's scoped execution window.
type upperOp struct{}

func (upperOp) Name() string { return "report" }

func (upperOp) Run(_ context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
	length := plain.Len() // metadata is fine outside the reveal scope
	var out []byte
	err := plain.Reveal(func(raw []byte) error {
		out = append(out, in...)
		out = append(out, ':')
		out = append(out, []byte(fmt.Sprintf("secret-%d-bytes", length))...)
		return nil
	})
	return out, err
}

func main() {
	hub, err := secret.New(
		secret.WithPlaintextRefs(secret.Ref{Adaptor: "memory", Key: "db/password"}),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = hub.Close() }()

	if err := hub.Register(&inMemoryAdaptor{blobs: map[string]string{"db/password": "hunter2"}}); err != nil {
		log.Fatal(err)
	}
	if err := hub.RegisterOp(upperOp{}); err != nil {
		log.Fatal(err)
	}
	if err := hub.SetDefault("memory"); err != nil {
		log.Fatal(err)
	}

	result, err := hub.Execute(
		context.Background(),
		secret.Ref{Key: "db/password"},
		"report",
		[]byte("authenticated"),
	)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(result))
}
