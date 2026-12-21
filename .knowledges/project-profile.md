---
project_type: "library"
phase: "dev"
stack_familiarity: "senior_go_backend"
principles: ["KISS","YAGNI","SRP","Fail-Closed","Zero-SDK-Core"]
audit_cadence: "every_n_turns"
audit_every_n: 5
audit_skills_source: "https://github.com/rachmanzz/skills"
audit_skills: ["architecture-and-config-hygiene","resilience-and-error-handling","application-security-and-isolation","api-contracts-and-integrations","evidence-led-concurrency-and-delivery"]
dod_preset: "strict_dev"
dod_items: ["Unit and security tests pass (go test ./...)","Race detector clean (go test -race ./...)","Core has zero third-party backend SDK dependencies (go list -deps)","Fail-closed mlock and explicit buffer wipe verified","knl-view sources sync run after edits"]
vision: "Single pluggable Go module (library + optional CLI kit) between Go applications and third-party secret managers (GSM, HashiCorp Vault, custom vault-manager) with locked RAM isolation (mmap+mlock), ciphertext-only envelope (spa1), BE zero-plaintext consumption (KMS-style Encrypt/Decrypt/Sign/HMAC/Verify and Execute via OpAdaptor), and zero-plaintext relay passthrough."
v1_target: "Complete Milestones M1-M6: core and locked enclave, push rotation + optional CLI kit, Watcher/Versioner + subscribers, adaptortest.Conformance + adaptor guides, hardening + NFR benchmarks, and dynamic 75% MemAvailable RAM budget + Spot API + CryptoAdaptor."
future_potential: ""
hard_constraints: ["Core 100% Go stdlib (zero third-party backend SDKs)","Fail-closed when mlock fails (never fall back silently to heap)","Hub never reads os.Getenv (keys owned by integrator via KeyProvider)","BE never receives raw plaintext or keys (no public Hub.Get/*Secret.Reveal; Buffer.Reveal is scoped to OpAdaptor/Writer)","Repo ships no production adaptors (contracts, fake adaptor, and conformance kit only)"]
non_goals: ["Not a KMS/HSM replacement and does not store secrets itself","Not an IAM or granular authorization policy engine","No web UI or console","No cross-process shared memory in v1","No production third-party backend adaptors bundled in repo","No absolute guarantee against Go runtime stack growth or register spills"]
project_constraints: ["Follow AGENTS.md knl-view protocol: sources trace before edits and sources sync after edits","Record architectural decisions in .knowledges/decisions/"]
updated_at: 1797822159537
---

# Project Profile & Constitution

- **Project Type:** `library`
- **Phase:** `dev`
- **Stack Familiarity:** senior_go_backend

## Vision & Core Flow

Single pluggable Go module (library + optional CLI kit) between Go applications and third-party secret managers (GSM, HashiCorp Vault, custom vault-manager) with locked RAM isolation (mmap+mlock), ciphertext-only envelope (spa1), BE zero-plaintext consumption (KMS-style Encrypt/Decrypt/Sign/HMAC/Verify and Execute via OpAdaptor), and zero-plaintext relay passthrough.

## v1 Target vs. Future Potential

- **v1 Target:** Complete Milestones M1-M6: core and locked enclave, push rotation + optional CLI kit, Watcher/Versioner + subscribers, adaptortest.Conformance + adaptor guides, hardening + NFR benchmarks, and dynamic 75% MemAvailable RAM budget + Spot API + CryptoAdaptor.
- **Future Potential (Keep Door Open):** Not specified

## Hard Constraints & Non-Goals

- **Hard Constraint:** Core 100% Go stdlib (zero third-party backend SDKs)
- **Hard Constraint:** Fail-closed when mlock fails (never fall back silently to heap)
- **Hard Constraint:** Hub never reads os.Getenv (keys owned by integrator via KeyProvider)
- **Hard Constraint:** BE never receives raw plaintext or keys (no public `Hub.Get`/`*Secret.Reveal`; `Buffer.Reveal` is scoped to `OpAdaptor`/`Writer`)
- **Hard Constraint:** Repo ships no production adaptors (contracts, fake adaptor, and conformance kit only)
- **Non-Goal:** Not a KMS/HSM replacement and does not store secrets itself
- **Non-Goal:** Not an IAM or granular authorization policy engine
- **Non-Goal:** No web UI or console
- **Non-Goal:** No cross-process shared memory in v1
- **Non-Goal:** No production third-party backend adaptors bundled in repo
- **Non-Goal:** No absolute guarantee against Go runtime stack growth or register spills
- **Project Rule:** Follow AGENTS.md knl-view protocol: sources trace before edits and sources sync after edits
- **Project Rule:** Record architectural decisions in .knowledges/decisions/

## Principles Constitution (Priority Order)

1. **KISS**
2. **YAGNI**
3. **SRP**
4. **Fail-Closed**
5. **Zero-SDK-Core**

## Audit Policy & Definition of Done

- **Audit Cadence:** `every_n_turns` (every 5 changes when `every_n_turns`)
- **Audit Skills Source:** `https://github.com/rachmanzz/skills`
- **Audit Skills:** architecture-and-config-hygiene, resilience-and-error-handling, application-security-and-isolation, api-contracts-and-integrations, evidence-led-concurrency-and-delivery
- **DoD Preset:** `strict_dev`
  - [ ] Unit and security tests pass (go test ./...)
  - [ ] Race detector clean (go test -race ./...)
  - [ ] Core has zero third-party backend SDK dependencies (go list -deps)
  - [ ] Fail-closed mlock and explicit buffer wipe verified
  - [ ] knl-view sources sync run after edits
