# Scheduled re-signing

Catalogue indexes carry an `expires` time (30 days by default) so a frozen
or abandoned catalogue stops being trusted. The publishing host re-signs
every channel weekly with a systemd user timer.

| File | Installed to |
| --- | --- |
| `resign-run.sh` | `~/.local/lib/woodhouse-catalogue/resign-run.sh` |
| `woodhouse-catalogue-resign.service`, `.timer` | `~/.config/systemd/user/` |

Prerequisites on the host: `whcatalogue` in `~/.local/bin`
(`go install github.com/woodhouseio/woodhouse-sign/cmd/whcatalogue@latest`),
the key from `whcatalogue keygen` in `~/.config/woodhouse-catalogue/keys/`,
a clone of the catalogue data repo in `~/woodhouse-catalogue` that can push,
and lingering enabled (`loginctl enable-linger`) so the timer runs without a
login. Other locations go in `~/.config/woodhouse-catalogue/resign.env` (see
the script header).

Install or update:

    install -D -m 755 deploy/resign-run.sh ~/.local/lib/woodhouse-catalogue/resign-run.sh
    install -m 644 deploy/woodhouse-catalogue-resign.* ~/.config/systemd/user/
    systemctl --user daemon-reload
    systemctl --user enable --now woodhouse-catalogue-resign.timer

Run once by hand: `systemctl --user start woodhouse-catalogue-resign.service`,
then `journalctl --user -u woodhouse-catalogue-resign`.

The script refuses to touch a checkout with uncommitted changes or unpushed
commits, so a manual `add` or `promote` in progress is never overwritten; the
run fails and the next one retries.
