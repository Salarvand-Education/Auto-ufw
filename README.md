# Salarvand UFW Manager

SSH-aware UFW management for Debian/Ubuntu. The manager is designed to avoid
the common failure where UFW is enabled or reset before the active SSH port is
allowed.

## Quick start

```bash
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/Salarvand-Education/Auto-ufw/main/ufw.sh)"
```

## Safe behavior

- Detects SSH ports from the current `SSH_CONNECTION`, `sshd -T`, and
  `sshd_config` before enabling UFW.
- Adds SSH allow rules before `ufw --force enable`.
- Re-adds SSH access after a rule reset and re-enables UFW only if it was
  active before the reset.
- Uses `ss` for listening-port discovery; `netstat` is no longer required.
- Shows `apt-get` output instead of hiding installation failures.

## Command-line use

These options are useful for automation and are used by Server Defender:

```bash
# Install UFW if needed and allow one or more SSH ports without enabling UFW.
sudo bash ufw.sh --allow-ssh-port 22 --allow-ssh-port 2222

# Detect and allow the current SSH ports without enabling UFW.
sudo bash ufw.sh --prepare-ssh

# Show status.
sudo bash ufw.sh --status
```

`--allow-ssh-port` and `--prepare-ssh` deliberately do **not** enable UFW.
This lets a caller prepare and verify access before turning the firewall on.

## Interactive menu

1. Show listening ports and UFW rules
2. Add a TCP/UDP port
3. Add currently listening service ports
4. Enable/disable UFW safely
5. Reset all rules, restoring SSH access first

For a server behind a provider firewall, also allow the SSH port in the
provider's firewall/security-group settings.