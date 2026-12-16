# Cron / Systemd Push Rotation (`examples/cron-rotate`)

Reference systemd unit templates (`secret-adaptor.service` and `secret-adaptor.timer`) for scheduled push rotation (`hub.Rotate`) with multi-backend fan-out and value-free journald logging.

## 1. Assemble & Install the Binary

`cmd/secret-adaptor/main.go` ships with zero third-party backend SDKs. Register your backend adaptors (for example GSM, HashiCorp Vault, or a custom vault-manager) in `registerAdaptors()`, then build the static binary:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/secret-adaptor ./cmd/secret-adaptor
```

## 2. Provision Keyfile & JSON Configuration

Keys are never passed via environment variables. Create a dedicated service account and provision a 32-byte raw (or 64-character hex) envelope master key with strict `0400` permissions:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin secret-adaptor
sudo install -d -o secret-adaptor -g secret-adaptor -m 0750 /etc/secret-adaptor

# Generate a 32-byte AES-256 envelope master key (never stored in env vars)
head -c 32 /dev/urandom | sudo tee /etc/secret-adaptor/master.key > /dev/null
sudo chown secret-adaptor:secret-adaptor /etc/secret-adaptor/master.key
sudo chmod 0400 /etc/secret-adaptor/master.key
```

Create `/etc/secret-adaptor/config.json` (`0640`, owned by `root:secret-adaptor`):

```json
{
  "default": "primary",
  "rotate": {
    "length": 32,
    "format": "base64url"
  },
  "ref_transitions": {
    "db/password": "immediate"
  },
  "adaptors": {
    "primary": {
      "type": "gsm",
      "project": "my-gcp-project"
    },
    "replica": {
      "type": "hashivault",
      "addr": "https://vault.internal:8200",
      "mount": "secret"
    }
  }
}
```

## 3. Preflight Check with `doctor`

Run `doctor` as the `secret-adaptor` user to verify `RLIMIT_MEMLOCK`, `mmap+mlock` locked RAM isolation, `75% MemAvailable` ceiling, keyfile permissions, and adaptor registration before enabling the timer:

```bash
sudo -u secret-adaptor /usr/local/bin/secret-adaptor \
  --key-id k1 \
  --key-file /etc/secret-adaptor/master.key \
  doctor --config /etc/secret-adaptor/config.json
```

## 4. Enable the Systemd Timer

```bash
sudo install -m 0644 examples/cron-rotate/secret-adaptor.service /etc/systemd/system/secret-adaptor.service
sudo install -m 0644 examples/cron-rotate/secret-adaptor.timer /etc/systemd/system/secret-adaptor.timer
sudo systemctl daemon-reload
sudo systemctl enable --now secret-adaptor.timer

# Trigger an immediate one-shot rotation and inspect value-free logs:
sudo systemctl start secret-adaptor.service
journalctl -u secret-adaptor.service -n 20 --no-pager
```
