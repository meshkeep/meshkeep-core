# Field test host depot

Runs one host depot unattended on a small Linux computer with a stock MeshCore companion on USB serial. Design: [ADR 0029](https://github.com/meshkeep/meshkeep-spec/blob/main/docs/adr/0029-early-field-test.md). Issue: meshkeep/meshkeep-spec#100.

Bench test 4 passed on 2026-12-17 ([bench results](https://github.com/meshkeep/meshkeep-spec/blob/main/docs/bench-results/2026-12-17-r3/README.md)).

## What you need

- A Debian or Ubuntu computer with systemd and a fixed place to sit.
- A companion on USB serial running stock companion firmware at the version pinned in [firmware facts](https://github.com/meshkeep/meshkeep-spec/blob/main/docs/firmware-facts.md).
- `mkhost` built from the same tagged meshkeep-core release as the test app. Install Rust with [rustup](https://rustup.rs), then:

  ```
  git clone --branch <release tag> https://github.com/meshkeep/meshkeep-core
  cd meshkeep-core
  cargo build --release -p meshkeep-host
  sudo install target/release/mkhost /usr/local/bin/
  ```

A depot on a stock companion cannot store the longest messages or replay over the longest routes. Each time that happens it logs a line saying so; see the [known limits](https://github.com/meshkeep/meshkeep-spec/blob/main/docs/bench.md#known-limits-of-the-host-depot).

## Companion radio settings

Set the companion's frequency, bandwidth, spreading factor and coding rate to what the group already uses, with the MeshCore app or the serial console, before starting the service. Leave the rest stock.

## Invite and provisioning

An invite holds the channel secret. It is printed to stdout and written to the file you name with mode 0600; it is never logged. Do these on a machine you trust, in a private directory.

1. Create version 1 (no depots). It is a working file, never handed out.

   ```
   mkhost invite create --event "Field test" --from 2027-03-06 --until 2027-03-07 --out invite.txt
   ```

   Dates are UTC days; the window runs from the start of `--from` to the end of `--until`. Add `--espnow-channel <1-13>` only if the depots use another ESP-NOW channel.

2. Provision the depot from it. This prints the depot ID. The provisioning file holds the depot keys, never the channel secret.

   ```
   mkhost provision --invite-file invite.txt --out depot.toml
   ```

3. Reissue the invite with that depot. This writes version 2, the invite you hand to members, and prints it with a terminal QR code. The terminal QR code scans on a dark terminal only; `invite.svg` (mode 0600) is the same code as an image to share with members. Keep both private.

   ```
   mkhost invite reissue --in invite.txt --add-depot <depot ID> --out invite.txt --qr-svg invite.svg
   ```

## Install and start

```
sudo useradd --system --home-dir /var/lib/meshkeep-depot --shell /usr/sbin/nologin meshkeep-depot
sudo install -d -m 0700 -o meshkeep-depot -g meshkeep-depot /etc/meshkeep-depot
sudo install -m 0600 -o meshkeep-depot -g meshkeep-depot depot.toml /etc/meshkeep-depot/depot.toml
sudo install -m 0644 mkhost-depot.service /etc/systemd/system/
```

Edit `--port` in the unit to the companion's stable path (`ls /dev/serial/by-id/`), then:

```
sudo systemctl daemon-reload
sudo systemctl enable --now mkhost-depot
```

## Check and read the logs

```
systemctl status mkhost-depot
journalctl -u mkhost-depot -f
```

`radio connected` means the companion answered. `radio connect failed` and `radio lost` are retried every 5 seconds. The service restarts on failure.

## After the test

Stop the service, back up the state if you want it, then wipe the secrets:

```
sudo systemctl disable --now mkhost-depot
sudo tar -C /var/lib -czf meshkeep-depot-backup.tar.gz meshkeep-depot
sudo rm -rf /var/lib/meshkeep-depot /etc/meshkeep-depot
shred -u invite.txt depot.toml
```

The backup holds stored ciphertext and the depot keys: keep it private or delete it.
