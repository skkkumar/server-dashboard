# server-dashboard

A tiny fleet dashboard for Windows servers on a Tailscale tailnet.

- **Dashboard UI**: static page on GitHub Pages ([docs/index.html](docs/index.html)).
  Live at: https://skkkumar.github.io/server-dashboard/
- **Agent** ([docs/agent.ps1](docs/agent.ps1)): dependency-free PowerShell HTTP API on each
  server (status, SSH key management). Listens only on `127.0.0.1:8484`; exposed to the
  tailnet with TLS via `tailscale serve`, so it is reachable **only from your own devices**.
- **Installer** ([docs/setup.ps1](docs/setup.ps1)): one admin-PowerShell command sets up a
  brand-new Windows machine: OpenSSH server + fleet key, firewall, Fast Startup off,
  Tailscale, agent, `tailscale serve`.

## Connect a client (laptop)

```powershell
irm https://skkkumar.github.io/server-dashboard/client-setup.ps1 | iex
```

Joins Tailscale, creates `~/.ssh/id_ed25519_fleet`, registers it on the servers via the agent
API (needs the fleet token), writes SSH aliases, and installs the `fleet` command:
`fleet status`, `fleet run <server|auto> <cmd>`, `fleet push/pull <server> <path>`.

## Add a machine

```powershell
irm https://skkkumar.github.io/server-dashboard/setup.ps1 | iex
```

Unattended (Tailscale pre-auth key + shared fleet token):

```powershell
iex "& { $(irm https://skkkumar.github.io/server-dashboard/setup.ps1) } -AuthKey tskey-auth-XXXX -DashToken YOURTOKEN"
```

Then add the machine to [docs/servers.json](docs/servers.json) (the installer prints the line).

## Security model

- Live data never touches GitHub; the browser fetches each agent directly over the tailnet.
- Agents are unreachable from the public internet (no `tailscale funnel` anywhere).
- Adding/removing SSH keys requires the fleet token (`C:\ProgramData\ServerDash\token.txt`
  on each server) and is CORS-locked to the dashboard origin.
- The dashboard page itself is public; it contains no secrets.
