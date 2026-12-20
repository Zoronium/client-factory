# Setup: what you do by hand

## What this is

The **factory** is the code in this folder (`C:\client-factory`). You run it on your PC. It creates one
**client instance** per customer on a Linux **docker host** (a server with Docker that you reach by
SSH, called `my-server` below; or Docker on this PC, section P). Each instance has the
**gate** and one of two kinds of assistant, chosen with `new-client --app` (the admin page: "What kind of assistant?"):

* **LibreChat** (`--app librechat`): chat, fast. Its own MongoDB database is a third container. Every person
  has a private account and cannot see anyone else's chats. The gate signs them in, so there is no second login.
* **Hermes Agent** (`--app hermes`, the default on the command line): an AI agent with tools and a browser UI
  (open source, Nous Research). One account for the whole company, so everyone sees all chats.
* **gate**: our small proxy in front of it. It is the only way in: it checks the visitor's login (Cloudflare
  Access or Clerk) and an allow-list of emails. The assistant has no route to the internet, the docker host or
  other clients. For Hermes the gate is also its only way out (an allow-list of `host:port` it may reach, called
  `egress_allow`).

Design: `SPEC.md`. Run every command below from `C:\client-factory`
in PowerShell.

Also in this file: the admin web page (G), the AI gateway (H), presets (I), people in bulk (J), lock-down (K),
backups (L), health (M), audit (N), locks (O).

## Order of work for one new client

1. Prepare your PC and the docker host once (sections A and B).
2. Pick the client's hostname, e.g. `client-b.yourdomain.com`, and its auth: Cloudflare Access (section C)
   or Clerk (section D). Do that section's vendor steps first: `new-client` needs values from them.
3. Put the client's model key in `.env` (section E), or, for a company on the AI gateway, add the provider key once (section H).
4. Run `new-client` (section F), or use **New company** in the admin page (section G). It prints the gate's port on the docker host.
5. Add the tunnel route for the hostname with that port (section C, step 3).
6. Check (section F) and open `https://<hostname>` in a browser.

## A. Your PC (once)

1. Install `uv`, the Docker CLI (client only; no Docker Desktop needed) and OpenSSH.
2. An entry in `~/.ssh/config` for the docker host that logs in without a password prompt, e.g. `Host my-server`.
   The SSH user must be allowed to run `docker` (member of the `docker` group).
3. Create `C:\client-factory\.env` as UTF-8 (Notepad, or `Set-Content -Encoding utf8`; not `>` in Windows
   PowerShell 5.1, which writes UTF-16). Never commit it; git ignores it. One `NAME=value` per line, no quotes:

   ```text
   FACTORY_DOCKER_HOST=ssh://my-server
   CLIENT_B_MODEL_KEY=<the client's model key>
   CLERK_SECRET_CLIENT_B=sk_test_...
   CLERK_JWT_CLIENT_B=-----BEGIN PUBLIC KEY-----\nMIIB...\n-----END PUBLIC KEY-----
   ```

   Only the first line is needed now; sections D and E explain the others.
4. Check that the factory can reach Docker (this must list containers, not ask for a password):

   ```powershell
   docker -H ssh://my-server ps
   ```

## B. The docker host (once)

1. Docker Engine running. The factory pulls the pinned Hermes or LibreChat (and MongoDB) image and builds the gate
   image on first use (about 1.2 GB once).
2. Gates listen on `127.0.0.1:3200-3249` of the host only; the factory publishes nothing to the internet.
3. `cloudflared` installed and running as a service with one tunnel (Cloudflare Zero Trust → Networks →
   Tunnels → create → follow its install command for this host). Any other reverse proxy works if it sets
   `Host` to the client's hostname, streams responses and passes WebSocket upgrades.

## C. Cloudflare (tunnel for every client; Access only for `--auth cloudflare-access`)

1. A Cloudflare account with your domain on it.
2. Access clients only, before `new-client`: Zero Trust → Access → Applications → Add → Self-hosted, for the
   client's hostname, with a policy allowing the client's emails. One application per client. Copy:
   * team domain, e.g. `https://myteam.cloudflareaccess.com` (lowercase, no trailing `/`) → `--cf-team-domain`
   * Application Audience (AUD) tag (application → Additional settings) → `--cf-aud`
3. After `new-client`, the easy way (a Cloudflare Tunnel the factory runs itself, no port opened):
   * Once: run the one command that `uv run factory.py tunnel up` prints when it has no permission yet (it is
     `docker run --rm -v <this folder>\data\cloudflare:/home/nonroot/.cloudflared cloudflare/cloudflared:2026.12.2 tunnel login`).
     A browser opens: sign in and pick the domain. This saves `data/cloudflare/cert.pem` (a secret, git-ignored).
   * `uv run factory.py tunnel up` makes the tunnel once, adds one DNS record per company address, and starts `fac-tunnel`.
     It never overwrites or deletes a DNS record: a name that already has one is reported and left alone. Companies with the dev
     login, a port, or a `.localhost`, `.ts.net`, `.example` or `.test` name are never connected. An address must be under the domain you picked.
     Run it again after a new or removed company; it changes nothing when nothing changed. `tunnel status` shows the state.
   * Or by hand, as below.

   By hand: in the tunnel add a route (public hostname) `client-b.yourdomain.com` → service
   `http://127.0.0.1:<port new-client printed>`. In that route open **Additional application settings → HTTP**
   and set **HTTP Host Header** to the client's hostname. The gate refuses any other `Host`.
4. Not yet tested with real Cloudflare: WebSocket upgrades through the tunnel and the Access header on them.
   (Hermes only: LibreChat uses none.) If the chat page loads but never connects or shows replies, that is the likely cause; the fix (not built)
   is for the gate to also accept the `CF_Authorization` cookie on WebSocket requests.

### A private address for a pilot, without a domain (Tailscale)

Only devices signed in to your own Tailscale can open it; the certificate is real. Choose a free port, e.g. 8445. Create the company with
`--hostname <server>.<tailnet>.ts.net:8445`, then on the server, with the port that `new-client` printed:

```powershell
ssh -t my-server "sudo tailscale serve --bg --https=8445 http://127.0.0.1:3200"
```

Undo it with `ssh -t my-server "sudo tailscale serve --https=8445 off"`. Never use `tailscale funnel` here: that makes it public.

## D. Clerk (for `--auth clerk`)

Development instances only: the factory refuses `pk_live_` / `sk_live_` keys.

1. dashboard.clerk.com → create one application per client (it starts as a development instance). Name it
   **exactly like the client's `--name`** (e.g. `Client B Ltd`): Clerk shows that name on the sign-in screen,
   so it is what the client's staff see. Then, in Configure → User & authentication, turn off the social
   providers you do not want (e.g. GitHub), so staff only see the ways to sign in you chose.
2. API keys page: copy the publishable key `pk_test_...` → `--clerk-publishable-key` (not secret).
3. Secret key `sk_test_...` → `.env` as e.g. `CLERK_SECRET_CLIENT_B=...`; pass the name:
   `--clerk-secret-ref CLERK_SECRET_CLIENT_B`.
4. Optional (fewer calls to Clerk): API keys → JWT public key (PEM) → `.env` on one line with `\n` for line
   breaks, as e.g. `CLERK_JWT_CLIENT_B`; pass `--clerk-jwt-key-ref CLERK_JWT_CLIENT_B`.
5. Restrict who can create an account: Configure → Restrictions → turn on the allowlist (or sign-up mode
   "Restricted") with the client's emails or domain. Otherwise anyone can sign up on the sign-in page and only
   then sees the gate's "No access" page.
6. HTTPS still comes from the tunnel (section C, steps 1 and 3; no Access application). Staff will see Clerk's
   **"Development mode"** banner on the sign-in screen, because only development keys are allowed; that is
   expected (tell them, or paste `welcome <id>`, section F).
7. Tested on 14 Dec 2026 with a real development instance: the sign-in form renders on the gate's page and a
   forged token is refused. A full sign-in (typing a password) was not done. Users sign in at
   `https://<hostname>/__gate/sign-in` and sign out at `https://<hostname>/__gate/sign-out`.

## E. Model keys

* The key stays in the client's gate container; the assistant (Hermes or LibreChat) only gets a token that works on
  its own gate. Still give each client its **own revocable key** (anyone with Docker access on the host can read the
  gate's environment). Best: the shared AI gateway (section H: nothing to put in `.env` per company, and a monthly
  budget). Without it, use the provider's key with `--connector anthropic|deepseek|gemini|openrouter`.
* Put it in `.env` under a per-client name (e.g. `CLIENT_B_MODEL_KEY`) and pass that name as `--key-ref`. The
  factory refuses two clients with the same `--key-ref`.
* Connectors: `openai-compatible` (any OpenAI-style API, needs `--base-url`, e.g. your gateway's `.../v1`);
  `byo` (same, but the key belongs to the client); `anthropic`, `deepseek`, `gemini`, `openrouter` (the
  provider's own endpoint, no `--base-url`); `gateway` (section H, no `--key-ref`). LibreChat companies cannot use
  `anthropic`: use `gateway` with a model such as `anthropic/<model>`.

## F. Create, check, change, remove

Emails and domains in lowercase. Without `--app`, `new-client` makes a Hermes company.

LibreChat (chat) client with Clerk, from the `general-assistant` preset (it sets the gateway connector, the model and the
budget; add `--model <provider>/<model>`, and that provider's key to the gateway (section H); do the Clerk steps in
section D first):

```powershell
uv run factory.py new-client client-d --app librechat --preset general-assistant --name "Client D Ltd" --contact help@youragency.com --hostname client-d.yourdomain.com --auth clerk --clerk-publishable-key pk_test_... --clerk-secret-ref CLERK_SECRET_CLIENT_D --allow-domain clientd.com
```

Cloudflare Access client (Hermes):

```powershell
uv run factory.py new-client client-a --name "Client A Ltd" --contact help@youragency.com --hostname client-a.yourdomain.com --auth cloudflare-access --cf-team-domain https://myteam.cloudflareaccess.com --cf-aud <AUD-tag> --connector anthropic --model <model-id> --key-ref CLIENT_A_MODEL_KEY --allow-email owner@clienta.com
```

Clerk client (Hermes) with your own model gateway:

```powershell
uv run factory.py new-client client-b --name "Client B Ltd" --contact help@youragency.com --hostname client-b.yourdomain.com --auth clerk --clerk-publishable-key pk_test_... --clerk-secret-ref CLERK_SECRET_CLIENT_B --connector openai-compatible --base-url https://your-gateway.example/v1 --model <model-id> --key-ref CLIENT_B_MODEL_KEY --allow-domain clientb.com
```

`--name` is the company name the client's staff see (on the gate's pages, and as the Clerk application's name).
`--contact` (e.g. `help@youragency.com`) is what a refused visitor is told: "Ask <contact> to add you"; without
it you get a warning, not an error. Required always: `--name --hostname --auth` and at least one `--allow-email` or
`--allow-domain` (repeatable). Also needed: `--connector` and `--model` (a `--preset` can supply them), and `--key-ref`
(not for `--connector gateway`, which needs `--monthly-budget` instead; a preset can supply that too). `--no-lockdown`
is for Hermes only. Success prints
`client-b listening on the docker host at 127.0.0.1:<port>` and a **Next steps** block with your real values
(tunnel route, vendor setup, `check`, `welcome`); do those in order.
If it fails after writing `clients/client-b/` (key missing, docker unreachable), fix the cause and run
`uv run factory.py start client-b`; running `new-client` again says "already exists".

Before the first client, or when something fails, run the doctor. It prints one `OK` or `FAIL` line per
check (`.env` is UTF-8, docker host set and reachable, `gate/` present, each client's file valid and its keys
present, no key name shared with another client) and, on `FAIL`, the next step. A client without `settings.contact` gets a `WARN` line (not a failure). It never prints a key. Exit code 1 if anything failed.

```powershell
uv run factory.py doctor
```

See all clients (id, state, port, address, login type, and spend for gateway companies). With no clients it prints a
`new-client` command shape:

```powershell
uv run factory.py list
```

`running` = gate healthy, refusing strangers, the assistant ready. `starting` = the assistant is still booting
(LibreChat about 10 s, Hermes 30 to 60 s after start; try again). Staff who open the address meanwhile see a page
"... is starting" that opens the assistant by itself when it is ready. `unhealthy` or `stopped` = read the logs
(below). The reason for `unhealthy` is printed under the table. Exit code 0 only if none is `starting`, `unhealthy`
or invalid. `status` with no id is the same as `list`; `status <id>` shows one client.

Logs of one client (last 100 lines of every container: the gate, and the assistant, which for LibreChat means its chat
and database containers; `--tail 20` for fewer, `--gate` or `--app` for one):

```powershell
uv run factory.py logs client-b --gate --tail 20
```

Check the public address from your PC. It asks `https://<hostname>/__gate/health` (wants `200 ok`) and then
`https://<hostname>/` with no login (wants 401, 403 or a redirect; a `200` means the gate is open or bypassed).
A failure says which part broke: DNS (tunnel route missing), TLS (Cloudflare not in front), refused, or
404/502 (the tunnel route points at the wrong port; it shows the right one), or `bad_host` (the tunnel sends
the wrong `Host`: set HTTP Host Header to the hostname, section C step 3). For Cloudflare Access clients the
health page is answered by Access, which is reported as OK; `list` is then the check of the gate itself.

```powershell
uv run factory.py check client-b
```

Allow or stop allowing people (contain `@`) or whole domains (no `@`), one or several in one call, in lowercase
or not. It edits `clients/<id>/client.yml` (hand edits in the generated files do not block it) and hands the new list to the running gate, which
picks it up by itself: **no restart and nobody is signed out**. It prints what changed, then the step still
needed at your login vendor (the Clerk allowlist or the Access policy: the gate's list is only one of the two
doors). If the client is not running it says so; run `start <id>`. If docker cannot be reached it exits with an error: the change is saved in `client.yml` but NOT applied to the live gate; once docker is back run `restart <id>`. If the client was started before live lists
existed it says NOT APPLIED YET; run `restart <id>` once. It refuses a duplicate, an entry that is not there,
and removing the last entry (nobody could sign in), and then changes nothing:

```powershell
uv run factory.py allow client-b add new.person@clientb.com
```

```powershell
uv run factory.py allow client-b remove clientb.com
```

```powershell
uv run factory.py allow client-b add ann@clientb.com bob@clientb.com
```

Give the client's staff a plain-language note (address, how to sign in and out, whom to contact, and either that each
person has a private account (LibreChat) or that the whole team shares one assistant and sees each other's chats
(Hermes)); paste it into an email:

```powershell
uv run factory.py welcome client-b
```

Change anything else (name, tone, model, `starters` in LibreChat, `egress_allow` in Hermes): edit
`clients/<id>/client.yml` (or use the **Assistant** section of the company's page, section G), then:

```powershell
uv run factory.py generate client-b
```

```powershell
uv run factory.py restart client-b
```

`drift client-b` shows settings changed inside the assistant since the last start (Hermes can change its own; for
LibreChat it only compares `librechat.yaml`); a restart resets them. Before restarting a running client the tool prints
a one-line warning: everyone is signed out and those settings are reset. It does not ask. (In LibreChat the gate signs
people in again by itself.)

Common failures print their next step: docker unreachable (check `ssh <host>` and the docker group), a missing
key (name the variable in `.env`), an invalid `client.yml` (the line and rule), a port already in use
(`list` shows each client's port; free it, then `start`), a failed gate build (run
`docker -H ssh://my-server build gate` for the full output; the files are in `gate/`).

Back up a client's data (Hermes: chats, memory, files; LibreChat: its database): pauses the agent (Hermes) or the
database (LibreChat) for the copy (nobody is signed out) and writes `data\backups\client-b-<date>.tar.gz` on this PC.
These files hold client chats: keep them private.

```powershell
uv run factory.py backup client-b
```

Restore one (replaces everything in the client's data; asks you to type the id):

```powershell
uv run factory.py stop client-b
uv run factory.py restore client-b data\backups\client-b-20261215-101500.tar.gz
uv run factory.py start client-b
```

A file made of another company is refused unless you add `--from-other <that company's id>`. A Hermes backup cannot
be restored into a LibreChat company, or the other way round.

Remove (asks you to type the id; `--confirm client-b` for scripts; run `backup` first to keep the chats):

```powershell
uv run factory.py remove-client client-b
```

It then prints the cleanup still needed by hand, with this client's values: delete the tunnel route for its
hostname, delete the Access application or Clerk application, and (unless it used the AI gateway, whose virtual key
is deleted for you) revoke the model key held in its `key_ref` and delete that line from `.env`.
The freed port goes to the next new client; a stale route to it is refused by that client's gate (wrong Host).

## G. The admin web page (this PC only)

Most of section F also works with buttons (not `logs`, `drift`, `restore`, `doctor`, `migrate-to-gateway`). Start it:

```powershell
uv run admin.py
```

It prints one address, `http://127.0.0.1:3100/?t=...`. Open it in your browser. **The link works once**: after
you open it, the browser holds a session, and a second try of the same link is refused. To get in again, stop
the program (Ctrl+C) and start it again for a new link.

It only listens on this PC (127.0.0.1). Nobody on your network or the internet can reach it, and other
websites cannot make it act. Close the window to stop it. Pages: Companies, New company, Backups, Health,
Audit log, AI gateway. It never shows a secret, only the names of environment variables.
Actions run one at a time; a long one (create, restart, backup) shows a progress page that goes on by itself.

**New company**, step by step:

1. Open **New company**. Under "What kind of assistant?" choose **Chat assistant (LibreChat)** (chosen already) or
   **Working agent (Hermes)**.
2. Fill in **Company name**, **Web address (hostname)** and **People who may sign in** (one email per line).
3. **How staff sign in**: Clerk is chosen. Open **Clerk sign-in settings** and give the publishable key (`pk_test_...`)
   and the name of the setting that holds the secret key (section D). The form fills both in when `.env` has
   `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` and `CLERK_SECRET_KEY` and no other company uses that name. For Cloudflare
   Access, open **Cloudflare Access settings**.
4. Optional: **Contact for staff who are refused**.
5. Press **Create the company**. When the progress page finishes it lists what is left by hand (tunnel route, check,
   welcome note, Clerk invitations).

**Advanced settings** (closed): short id (made from the company name if empty), preset (`general-assistant` is chosen),
where the AI model comes from (`gateway`), model, monthly budget, name of the model key setting, model service address.
With the gateway and the preset, leave them alone.

A company's page (**Manage**) has: **Open assistant**, **Start** or **Restart**, **Welcome note**; **Assistant** (model,
budget, tone, contact and, for chat, starter questions; after **Save** press **Restart now to apply**); **People who may
sign in**; **What the assistant may do** (Hermes only: lock-down and tool switches); **Custom settings**; **Backups and
maintenance** (**Back up now**, **Check the public address**, **Apply the budget to the gateway**, **Stop**); and
**Remove this company** (type its id).

### Two kinds of company

| | Chat assistant (LibreChat) | Working agent (Hermes) |
|---|---|---|
| Choose it for | Most companies | Clients who need an assistant that uses tools |
| Accounts | Private, one per person, made at the first visit; no second login | One, shared by the whole company |
| Chats | Each person sees only their own | Everyone sees all of them |
| Ready after a start | about 10 s | about 30 to 60 s |
| On the command line | `new-client ... --app librechat` | `new-client ... --app hermes` (the default there) |

The kind cannot be changed later: the chats are stored differently. Make a new company instead. In a LibreChat company you can
set the tone, the contact, custom settings and up to 4 starter questions; file uploads, tools and web search are off, and
its lock-down is always on.

## H. The AI gateway (one shared container for all companies)

The gateway (Bifrost) holds the provider keys, so a company never has one. Each company gets its own virtual key
with a monthly budget in US dollars. When the budget is spent, that company's model calls are refused. The gateway keeps
usage figures for 30 days but no prompt or reply text (it does not remove text an older setup stored), and it tries a
call again twice when the provider answers with an error.

1. Add a provider key to `.env`, one line per provider you use. The names are `GATEWAY_<PROVIDER>_KEY`, with
   provider one of `openai`, `anthropic`, `gemini`, `openrouter`, `groq`, `mistral`, `xai`, `deepseek`:

   ```text
   GATEWAY_ANTHROPIC_KEY=<your Anthropic key>
   ```

2. Start or update it (also run this after adding a key). The first time, it adds `GATEWAY_ADMIN_PASSWORD` to
   `.env` by itself. It leaves a working, unchanged gateway alone:

   ```powershell
   uv run factory.py gateway up
   uv run factory.py gateway status
   ```

   In the admin page: **AI gateway**, then **Start or update the gateway**.
3. A company uses it with `--connector gateway`. The model is written `provider/model`, for example
   `anthropic/claude-sonnet-4-5`. The budget is `--monthly-budget`, in USD, above 0. No `--key-ref` and no `--base-url`.
   **Only models the gateway can put a price on count against the budget.** An unpriced model works but costs
   "nothing" as far as the budget knows, so choose well-known models.
4. `uv run factory.py gateway key <id>` makes or updates a company's virtual key and budget (after you change the
   budget in `client.yml`; then `restart <id>`). `gateway key <id> --delete` removes it. `remove-client` does that too.
5. Spend shows in `list` and `health`.

Move an existing company from its own key to the gateway (rewrites `client.yml`, restarts, tells you which old
key to revoke):

```powershell
uv run factory.py migrate-to-gateway client-a --model anthropic/claude-sonnet-4-5 --budget 20
```

It is refused for a company already on the gateway, without a budget, or if the gateway has no key for that
provider. Nothing is changed when it refuses.

## I. Presets

A preset is a small file `presets/<name>.yml` with any of: `tone`, `starters`, `features`, `custom`, `lockdown`,
`model`, `monthly_budget`, `connector`. `starters` is for LibreChat; `features` and `lockdown` apply to Hermes only
(LibreChat has no tools to switch off, and is always locked down). Three ship: `general-assistant` (everything on),
`support-desk` (Hermes: no terminal, code or browser), `sales-team` (Hermes: no terminal or code). All three set the
gateway connector and a budget of 50; you choose the model. See them:

```powershell
uv run factory.py presets
```

Start a company from one. Flags you give win over the preset:

```powershell
uv run factory.py new-client client-c --app hermes --preset support-desk --name "Client C Ltd" --hostname client-c.yourdomain.com --auth clerk --clerk-publishable-key pk_test_... --clerk-secret-ref CLERK_SECRET_CLIENT_C --connector gateway --model anthropic/claude-sonnet-4-5 --monthly-budget 10 --allow-domain clientc.com
```

An unknown preset, or one with a bad field, is refused before anything is written. The admin page's **New
company** form has **Start from a preset** under Advanced settings. A preset is only a starting point: later changes to the preset do not touch
existing companies.

## J. People in bulk, and Clerk invitations

`allow` takes many emails, or a file. The file can be a CSV with an `email` column, or just emails separated by
lines, commas or spaces:

```powershell
uv run factory.py allow client-b add --file people.csv
uv run factory.py allow client-b add --file people.csv --invite
uv run factory.py allow client-b add --file people.csv --skip-bad
```

* **One bad line refuses the whole file**, with its line number, and nothing is changed. `--skip-bad` leaves bad
  lines out instead.
* People already on the list are skipped. Emails are lowercased.
* `--invite` (Clerk companies only) also asks Clerk to email each person an invitation. This **sends real
  emails** from Clerk. It uses the company's Clerk secret key from `.env`. A person already invited is reported, not an error.
* In the admin page: the company's page, **People who may sign in**: paste or upload, or **Add this domain**. For Clerk
  companies the box "Also send a Clerk invitation email to each new person" is **ticked at first**: untick it if you
  do not want real emails sent.

## K. Lock-down and feature switches

**LibreChat companies** are always locked down: the gate keeps closed LibreChat's admin pages, its own accounts and
passwords, API keys, shared links, tools and scheduled work, and refuses websockets. Nobody is an administrator, and
`--no-lockdown` is refused. What follows is for Hermes.

**Lock-down** (Hermes) is on for new companies (`--no-lockdown` turns it off; set `settings.lockdown` in `client.yml`).
With it on, staff can chat, use their sessions and files, and use harmless commands (`/new`, `/help`, `/clear`).
They **cannot** open or change the agent's settings, keys, model, tools, plugins, connections, updates or
profiles, use the browser terminal, or use settings commands in chat such as `/model`, `/config`, `/tools`,
`/skills`, `/plugins`, `/reload`, `/update`. Those are refused with "locked by your administrator".

**Feature switches** (Hermes only; `features:` in `client.yml`, or **What the assistant may do** on the company page)
turn tool groups off: `terminal`, `file`, `web`, `browser`, `code_execution`, `image_gen`, `memory`, `skills`, `vision`,
`delegation`, `cronjob`. Absent or `true` is on; `false` is off. Restart to apply.

**Custom settings** (both kinds; `custom:` in `client.yml`, or **Custom settings** on the company page) are notes you
write for the assistant, per company and per person (by email). They go into its instructions. **Limit:** in Hermes
everyone shares one account, so the agent cannot tell who is typing; in LibreChat it is told who is typing, but is given
everyone's notes. Per-person settings are only listed for it; they are not enforced. Do not use them for anything that
must be kept from a colleague.

## L. Backups

```powershell
uv run factory.py backup client-b
uv run factory.py backup --all
uv run factory.py backup --all --keep 7
uv run factory.py backups
uv run factory.py backups client-b
```

* Files go to `data\backups\<id>-<UTC date>-<time>.tar.gz`. A second backup in the same second gets `-2`, never an overwrite.
* `--keep N` (1 or more; 0 is refused) deletes that company's older backups beyond the newest N, never the one
  just made, and never another company's.
* `--all` backs up every company (with `--keep`, it trims every company's old files). If one fails, the others still run, and the exit code is 1.
* `backups` lists files with size and age. The admin page **Backups** lists them and has **Back up now** for each company and **Back up all companies**.
* These files hold client chats. Keep them private.
* Restore: stop the company, `restore <id> <file>` (type the id), start it. See section F.

## M. Health, and running it every day

```powershell
uv run factory.py health
uv run factory.py health --json
```

One line per company: state, spend and budget, percent used, days since the last backup, lock-down on or off.
Under it, a `PROBLEM` line for each of: unhealthy or still starting, state unknown, invalid `client.yml`, lock-down
off, no backup for 7 days (or never), budget 90% used, budget spent, gateway unreachable. A company you stopped on
purpose is not a problem. **Exit code 1 if any problem,** else 0.
`--json` has no secrets. The admin page **Health** shows the same, problems in red.

To run it every day at 08:00 on this PC and keep a log, open PowerShell and run this once (it uses your own
account; the PC must be on and you signed in):

```powershell
schtasks /Create /TN "Client factory health" /SC DAILY /ST 08:00 /TR "cmd /c cd /d C:\client-factory && uv run factory.py health >> data\health.log 2>&1"
```

Each run is appended to `C:\client-factory\data\health.log`; look for `PROBLEM`. Run it now to test:
`schtasks /Run /TN "Client factory health"`. Remove it: `schtasks /Delete /TN "Client factory health" /F`.
The task only writes a log. It does not alert you; open the log, or the Health page, each morning.

## N. Audit

```powershell
uv run factory.py audit
uv run factory.py audit --tail 50
uv run factory.py audit client-b
```

Every changing command adds one line to `data\audit.jsonl`: time (UTC), who (`cli` or `admin`), command,
company, outcome (`ok`, `refused` or `failed`), and a short summary. A refused command is logged too. It never
records a secret value. Emails are recorded for `allow` changes (it is your own record). The admin page **Audit
log** shows it with filters. The file only grows; keep or archive it as you like.

## O. Locks: what "is busy" means

Two changes to the same company at once could break it, so each changing command takes a lock for that
company (`data\locks\<id>.lock`). If another command (or the admin page) already holds it, the second one is
refused at once:

```text
client-b is busy: restart since 2026-12-16T08:01:10Z (pid 1234); try again when it finishes
```

Wait for the first to finish and run it again. Reading commands (`list`, `status`, `health`, `audit`, `logs`) never wait.
Changing the gateway or choosing ports uses a short factory-wide lock; that one waits a few seconds before
refusing.

If a command was killed (power cut, window closed), its lock file stays. The next command sees the holding
process is gone, says "took over a stale lock", and carries on. You do not need to delete anything. If it
still says busy, the holder really is running: look at the pid in Task Manager.

Running a command twice is safe: `start`, `restart`, `allow add` (people already there are skipped),
`gateway up`, `backup` and `remove-client` all give the same end state. A `new-client` that failed half way
can be run again to finish.

## P. Run everything on a Windows PC (instead of a server)

The same factory, gateway and companies run in Docker Desktop on a Windows 10/11 PC. No Linux server and no SSH.

1. Install Docker Desktop, uv, and (for a public address) cloudflared. Restart Windows if asked.

   ```powershell
   winget install Docker.DockerDesktop astral-sh.uv Cloudflare.cloudflared
   ```

2. Open Docker Desktop once and accept its terms (its licence is paid for larger companies; check their
   terms). In Settings > General, switch on "Start Docker Desktop when you sign in". Companies then come back by
   themselves after a restart, once you have signed in to Windows.
3. Copy the factory folder to the PC **without** `.env`, `data\` and `clients\`.
4. Create `.env` in that folder with `FACTORY_DOCKER_HOST=local` and your keys (the names are in the table below).
5. Check, start the gateway, then open the admin page. The first run downloads about 1.5 GB.

   ```powershell
   uv run factory.py doctor
   ```

   ```powershell
   uv run factory.py gateway up
   ```

   ```powershell
   uv run admin.py
   ```

6. Public address: install the cloudflared service on this PC with the command Cloudflare shows for your tunnel,
   then follow section C. The route is still `http://127.0.0.1:<port>`.

Good to know:
- **The PC must stay on.** Set Windows to never sleep, or every company goes offline.
- A LibreChat company uses about 0.7 GB of memory, a Hermes company about 0.5 GB.
- Use one factory folder per Docker. Do not point two folders at the same one: they would pick the same ports.
- To move a company here: `backup` on the old setup, copy its `clients\<id>` folder and the backup file, then
  `generate`, `restore` and `start` here. Moving between an ARM server and an Intel/AMD PC is untested.

## Every environment variable

| Variable | Where | Secret | Purpose |
|---|---|---|---|
| `FACTORY_DOCKER_HOST` | `.env` or shell | no | Docker host: `ssh://my-server` for a server, or `local` for Docker Desktop on this PC (section P) |
| `<key_ref>` (one per client, your naming) | `.env` or shell | **yes** | The client's model key |
| `<clerk secret_key_ref>` (per Clerk client) | `.env` or shell | **yes** | Clerk development secret key `sk_test_...` |
| `<clerk jwt_key_ref>` (optional, per Clerk client) | `.env` or shell | no (public key) | Clerk JWT public key, PEM on one line |
| `GATEWAY_<PROVIDER>_KEY` (`OPENAI`, `ANTHROPIC`, `GEMINI`, `OPENROUTER`, `GROQ`, `MISTRAL`, `XAI`, `DEEPSEEK`) | `.env` | **yes** | A provider key held only by the shared AI gateway (section H) |
| `GATEWAY_OPENAI_BASE_URL` | `.env` | no | Points the gateway's `openai` provider at another OpenAI-style API (your own gateway's `.../v1`) instead of OpenAI. Models are then `openai/<name>`, e.g. `openai/auto` |
| `GATEWAY_ADMIN_PASSWORD` | `.env` | **yes** | Admin login of the gateway. `gateway up` makes it; never share it |
| `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY`, `CLERK_SECRET_KEY` | `.env` | secret key: **yes** | Optional. The admin page's **New company** form fills in the Clerk publishable key from the first, and the name `CLERK_SECRET_KEY` for the second, when both are set. |
| `FACTORY_ALLOW_DEV_AUTH=1` | shell, tests only | no | Allows the `dev` login, which trusts a plain header. Never in production |

Set inside the containers by the factory (you never set these): the company's gateway virtual key (`GATE_GATEWAY_VK`),
`GATE_CONFIG`, `GATE_MODEL_TOKEN`, the provider key variable, `HTTP(S)_PROXY`; for Hermes `HERMES_MANAGED` (lock-down),
the Hermes session token and `GATE_HERMES_TOKEN` (random each start); for LibreChat `GATE_OIDC_PEM`, `GATE_OIDC_SECRET`
and LibreChat's own settings (`OPENID_*`, `JWT_SECRET`, ...), also made new at each start.

## Checks after any change or upgrade

```powershell
uv run test_gate.py
```

```powershell
uv run test_factory.py
```

```powershell
uv run test_invites.py
```

```powershell
uv run test_admin.py
```

End to end for LibreChat (a real browser; Docker on this PC or `FACTORY_DOCKER_HOST`; it makes and removes only `lc-e2e`
things), and for the AI gateway's privacy and retry settings (on a throwaway gateway):

```powershell
uv run spike/librechat_e2e.py
uv run spike/gateway_private.py
```

Upgrading LibreChat: add the new version and its image digest to `IMAGES` in `librechat.py`, run `uv run test_gate.py` and
`uv run spike/librechat_e2e.py`, then per company set `librechat_version` in its `client.yml` and run `generate` and `restart`.
Back the company up first: LibreChat may change its database when it starts, and an older version may not read it afterwards.

Upgrading Hermes: find the new release's image digest (`docker -H ssh://my-server pull nousresearch/hermes-agent:<version>`
prints it), add `"<version>": "nousresearch/hermes-agent@sha256:..."` to `HERMES_IMAGES` in `factory.py`
(new clients use the last entry), run the three checks, then per client set `hermes_version` in its
`client.yml` and run `generate` and `restart`.
