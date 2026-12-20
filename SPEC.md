# Client factory: build spec

Written for Hermes companies; the LibreChat kind is in its own section, "LibreChat companies".

Decided 13 Dec 2026: the runtime is Hermes Agent v1.0.3,
one set of containers per client on a Docker host (tested on Linux arm64 and Docker Desktop).

## Shape per client `<id>`

```text
browser ─HTTPS─► Cloudflare tunnel / TLS front (manual, SETUP.md)
                    │
                    ▼ docker host 127.0.0.1:<port>  (3200-3249, sticky per client)
   network fac-<id>-edge (bridge)        network fac-<id>-int (--internal: no route out)
   ┌───────────────────────────┐         ┌──────────────────────────────┐
   │ fac-<id>-gate  (our image)│◄───────►│ fac-<id>-hermes               │
   │  :8080 auth gate          │         │  nousresearch/hermes-agent@…  │
   │  :3128 egress proxy       │         │  webapp :9120, volume         │
   │  :3129 model-key relay    │         │  fac-<id>-data → /opt/data    │
   └───────────────────────────┘         │                               │
        ▲ internet (model APIs,          └──────────────────────────────┘
          Clerk, Cloudflare certs)        HTTP(S)_PROXY=http://fac-<id>-gate:3128
```

* Hermes sits only on the internal network: it cannot reach the docker host's ports, other clients or
  the internet directly. Its only way out is the gate's egress proxy, which allows exact `host:port`
  entries only (`egress_allow`). This also blocks installing community plugins or skills from the internet.
  Model calls do not use the egress proxy: Hermes sends them to the gate's model-key relay (below).
* The gate is the only way in. It checks Host, the user's credential and the allow-list on every request,
  then forwards to `http://fac-<id>-hermes:9120` adding Hermes's session token.
* The real model key never enters the Hermes container. Hermes holds a random token made at each start
  (`FACTORY_MODEL_KEY`); the gate holds the real key and swaps it in on its model-key relay. The agent
  can read its token from `/proc`, but the token only works on its own gate's relay and only for model
  API paths. Per-client revocable keys are still advised (anyone with Docker access on the host can read
  the gate's environment). The factory refuses two clients sharing a `key_ref`.
* Secrets never appear in command-line arguments, files in git, logs or generated YAML. Docker gets them
  as `docker run -e NAME` (name only) with the value in the docker CLI's own environment.

## LibreChat companies (`librechat_version` instead of `hermes_version`)

```text
gate :8080  ──► fac-<id>-chat :3080 (LibreChat) ──► fac-<id>-db (MongoDB, volume fac-<id>-data → /data/db)
gate :8443  ◄── OpenID (TLS, internal network only)     both only on fac-<id>-int: no way out, no published port
gate :3129  ◄── model calls (per-start token in, real key out)
```

* **Sign-in.** The gate is LibreChat's OpenID Connect provider (`gate/oidc.py`: code flow, PKCE S256, RS256, codes work once for 60 s).
  `/__gate/oidc/authorize` is behind the gate's own login and allow-list; discovery, keys, token and userinfo are only on the internal
  TLS port. A page visit without a LibreChat session is sent to `/oauth/openid` straight away, so nobody sees a login page, and
  there is no second login. Each person's account is made at the first visit and is private: chats are never shared (shared links are closed).
  Certificate, signing key and client secret are made at each start and exist only in memory and the two containers' environments
  (gate: `GATE_OIDC_PEM`, `GATE_OIDC_SECRET`; gate config keys `app: librechat` and `oidc`).
* **While it starts.** A page visit that gets 502 or 503 from the app gets the gate's "... is starting" page. It asks `/readyz` (LibreChat)
  or `/api/status` (Hermes) every 2 s and opens the assistant by itself when that answers; it never reloads on a timer.
* **Cookies.** LibreChat's cookies get a prefix and a signature in the browser, from a secret made at each start and the person's email: a
  cookie copied to another person's name is dropped. The next person on
  a shared computer, and everyone after a restart, therefore gets a fresh sign-in and never an old session.
  LibreChat's own short-lived token (the browser's `Authorization`) passes only when it names the person signed in at the gate; any other is dropped.
* **Many tabs.** LibreChat's session token works once and its page does not coordinate tabs. The gate sends equal `POST /api/auth/refresh` calls (same person, same
  token, within `RENEW_SECONDS`) to LibreChat once and gives every tab that answer; an answer of 500 or above is not kept.
* **Always locked down.** The gate refuses `CHAT_LOCKED_PATHS` (admin pages, local accounts, passwords, API keys, shared links, ...), writes
  under `CHAT_LOCKED_WRITES` and all websockets. `settings.lockdown: false` is refused. Nobody is a LibreChat administrator.
* **Pages cannot call other sites.** A second `Content-Security-Policy` (`CHAT_CSP`): no picture in a reply makes a browser
  send anything elsewhere (a link that a person clicks still opens). Microphone, camera and location are off.
* **Settings** (`librechat.py`): one enforced assistant with the company's model, tone and custom settings; `settings.starters` (1 to 4 lines of
  120 characters) are the start questions. `features`, `skills`, `egress_allow` and the `anthropic` connector are refused. The one generated
  file is `librechat.yaml` (the company's tone and custom settings become its `promptPrefix`, with the name of the person typing); `custom.people` is refused, because everyone's
  assistant would know it. The file is copied into the chat container, and `drift` compares only it.
* **Backup** pauses the database while its volume is copied. Hermes and LibreChat backups cannot be mixed: each is recognised by a file
  inside (`config.yaml`, `WiredTiger`).

## client.yml (`clients/<id>/client.yml`, in git)

```yaml
id: sample                       # ^[a-z0-9][a-z0-9-]{0,30}$, equals folder name
name: Sample Client
hermes_version: 1.0.3            # must be a key of HERMES_IMAGES in factory.py (pinned digests). Exactly one of hermes_version and
                                 # librechat_version (a key of IMAGES in librechat.py, e.g. 0.8.9) is required: it says which app the company has
hostname: client-a.example.com   # public host the gate answers to; browser origin is https://<hostname>
auth:
  provider: cloudflare-access    # cloudflare-access | clerk | dev
  allowed_emails: [owner@example.com]   # and/or allowed_domains: [example.com]; at least one
  cloudflare: {team_domain: https://myteam.cloudflareaccess.com, aud: <AUD tag>}   # cloudflare-access only
  clerk: {publishable_key: pk_test_..., secret_key_ref: CLERK_SECRET_KEY_SAMPLE, jwt_key_ref: CLERK_JWT_KEY_SAMPLE}  # clerk only; jwt_key_ref optional
ai:
  connector: openai-compatible   # openai-compatible | anthropic | deepseek | gemini | openrouter | byo | gateway
  model: mock
  base_url: http://fac-mock:3199/v1   # required for openai-compatible and byo; no user:pass@, no ?query
  key_ref: SAMPLE_API_KEY        # NAME of an env var; ^[A-Z][A-Z0-9_]{2,63}$
  monthly_budget: 50             # US dollars; required for gateway (enforced there), recorded only for the others
egress_allow: []                 # Hermes only: extra host:port the agent may reach, e.g. ["api.github.com:443"]
skills: []                       # Hermes only: folder names under skills/ (our own only; each has SKILL.md)
settings:
  tone: Plain, friendly and brief.
  contact: help@youragency.com   # optional; a refused visitor is told "Ask <contact> to add you"
  starters: ["Help me plan my day."]   # LibreChat only, 1 to 4 lines of at most 120 characters
  working_hours: "09:00-18:00 Europe/London"   # recorded only
  lockdown: true                 # Hermes: staff cannot open or change the agent's settings (new-client default). LibreChat: always locked; false is refused
features: {terminal: false}      # optional, Hermes only; see "Features" below
custom: {company: {k: v}, people: {a@b.com: {k: v}}}   # optional; see "Custom settings"
```

Rules: `dev` provider needs `FACTORY_ALLOW_DEV_AUTH=1` at start. Clerk keys must be development keys:
publishable `pk_test_`, secret value `sk_test_` (checked at start, value never printed).

### Connector mapping (Hermes `config.yaml` `model:` block and container env)

Every connector is rendered as Hermes `provider: custom` pointing at the gate's relay:
`model: {default: <ai.model>, provider: custom, base_url: "http://fac-<id>-gate:3129", api_mode: <mode>, key_env: FACTORY_MODEL_KEY}`.
The gate forwards to the upstream below and adds the real key (from the env var named by `key_ref`).

| connector | relay upstream | real key sent as | `api_mode` |
|---|---|---|---|
| openai-compatible, byo | `ai.base_url` | `Authorization: Bearer` | `chat_completions` |
| anthropic | `https://api.anthropic.com` | `x-api-key` | `anthropic_messages` |
| deepseek | `https://api.deepseek.com/v1` | `Authorization: Bearer` | `chat_completions` |
| gemini | `https://generativelanguage.googleapis.com/v1beta/openai` (Google's OpenAI-compatible API) | `Authorization: Bearer` | `chat_completions` |
| openrouter | `https://openrouter.ai/api/v1` | `Authorization: Bearer` | `chat_completions` |

Why `custom` for all: Hermes ties its named providers to their own hosts (for example it forces the
Anthropic URL and only accepts OpenRouter URLs on openrouter.ai over https), so they cannot be pointed at
the gate; `custom` accepts any base_url and honours an explicit `api_mode`.

## Generated Hermes files (pushed into the volume with `docker cp` before start)

All generated files are in `data/clients/<id>/` (and a copy in `applied/`, which `drift` compares against), with `state.json` (the port,
the skills copied) and `allow.json` (the allow-lists copied into the gate). A LibreChat company has `librechat.yaml` instead of the files below.

`config.yaml`:

```yaml
model: {default: <model>, provider: custom, base_url: "http://fac-<id>-gate:3129", api_mode: <mode>, key_env: FACTORY_MODEL_KEY}
webapp: {enabled: true, host: 0.0.0.0, port: 9120, public_url: "https://<hostname>"}
terminal: {backend: local, cwd: /opt/data/workspace}
telemetry: {shared_metrics: {enabled: false, send: false, offer_version: 2}}   # no usage statistics, and Hermes does not ask staff about them
nous: {guest: false}
```

`SOUL.md`: `# Client instructions\n\nTone: <tone>\n`. Skills: `skills/<name>/` → `/opt/data/skills/<name>/`. With lock-down, a third file
`managed-config.yaml` has the same keys (below).

## Gate (`gate/gate.py`, `gate/Dockerfile`, `gate/requirements.txt`; image `factory-gate:<sha of gate/>`)

Python 3.12, aiohttp, PyJWT[crypto], clerk-backend-api 7.2.0, all pinned. Config from env:
`GATE_CONFIG` (JSON, no secrets) plus secret env vars `GATE_HERMES_TOKEN` (Hermes only; LibreChat has `GATE_OIDC_PEM` and `GATE_OIDC_SECRET`
instead), `GATE_MODEL_TOKEN` (the token the app holds), the env var named by `ai.key_ref` (the real model key; `GATE_GATEWAY_VK` for the
gateway connector), and for Clerk the env var named by `secret_key_ref` / `jwt_key_ref` (same names inside the container).

`GATE_CONFIG` keys: `hostname`, `upstream` (`http://fac-<id>-hermes:9120`), `provider`,
`allowed_emails`, `allowed_domains`, `cloudflare` {`team_domain`, `aud`, optional `certs_url` override
for tests}, `clerk` {`publishable_key`, `secret_key_env`, `jwt_key_env`, optional `api_url` override for
tests}, `app` (`librechat`; absent = Hermes), `oidc` {`host`, `port`} (LibreChat), `lockdown` (true: Hermes refusals below; LibreChat is always
locked), `egress_allow` [host:port], `listen_port` (8080), `egress_port` (3128), `client_name` and `contact`
(shown on the gate's pages), `model` {`upstream`, `key_env`, `header` (`authorization` or `x-api-key`),
`port` (3129)}, `allow_file` (`/tmp/factory-allow.json`: allow-lists the gate re-reads when the
file changes, so `factory allow` needs no restart; an invalid file keeps the last good lists).

Every request on :8080, in order:
1. `GET /__gate/health` → 200 `ok`, no auth (used by `status`).
2. `Host` must equal `hostname`. If `Origin` present it must equal `https://<hostname>`. Else 403.
3. `adapter.authenticate(request)` → `Identity(email, expires_at)` or `Refusal(401|403, reason)`.
   For the Clerk adapter, a refused page request (GET with `Accept` containing text/html) gets a 302 to
   `/__gate/sign-in` instead of a 401.
4. Allow-list: lower-cased email in `allowed_emails`, or the part after the last `@` in `allowed_domains`. Else 403.
5. Forward: drop request headers `Authorization`, `X-Hermes-Session-Token`, `Cf-Access-Jwt-Assertion`, `X-Factory-Dev-User`,
   hop-by-hop headers, and cookies named `factory_gate`, `cf_authorization`, `cf_appsession` or starting `__session`/`__client`/`__clerk`/`__refresh`. Set
   `Authorization: Bearer <GATE_HERMES_TOKEN>`. Keep `Host: <hostname>`. Stream bodies both ways
   (chunked uploads must work). Pass responses through except hop-by-hop headers. LibreChat companies differ (see "LibreChat
   companies"): no Hermes token, the browser's own `Authorization` passes only when it is that person's LibreChat token, only that person's prefixed cookies pass, websockets are refused.
6. WebSocket upgrades: same checks, then connect to the upstream with `token=<GATE_HERMES_TOKEN>`
   added to the query, relay messages both ways, close both sides at `expires_at` or when
   `adapter.still_valid(identity)` (called every 30 s) returns False.
7. Log one line per refusal: method, path without query, status, reason code. Never log credentials,
   cookies, tokens, emails or query strings.

Adapters (one interface, three classes):
* **cloudflare-access**: header `Cf-Access-Jwt-Assertion`; `PyJWKClient(<team_domain>/cdn-cgi/access/certs)`;
  `jwt.decode(algorithms=["RS256"], audience=aud, issuer=team_domain, options={"require": ["exp","iss","aud","nbf"]})`;
  claims must have `email` and `type == "app"`. Missing → 401 `no_credential`; invalid/expired/wrong aud → 401.
  `expires_at = exp`.
* **clerk**: `GET /__gate/sign-in` serves an HTML page loading ClerkJS for `publishable_key`
  (frontend API host decoded from the key) with Clerk's sign-in, then `POST /__gate/session` with
  `Authorization: Bearer <Clerk session token>`. That route runs `authenticate_request` with
  `jwt_key` (if set) and `authorized_parties=["https://<hostname>"]`, reads `sid`/`sub`, gets the primary
  email with the users API, applies the allow-list, stores an in-memory gate session (32 random bytes)
  and sets cookie `factory_gate` (HttpOnly, Secure, SameSite=Lax, Path=/; a gate session ends after 12 hours). Every request: look up the
  cookie, and at most every 30 s per session confirm `sessions.get(sid).status == "active"`. `GET /__gate/sign-out` ends the gate session
  and signs out of Clerk.
* **dev**: header `X-Factory-Dev-User: <email>`, no expiry. Gate refuses to start unless
  `FACTORY_ALLOW_DEV_AUTH=1`.

Egress proxy on :3128: `CONNECT host:port` and absolute-form plain HTTP (`GET http://host:port/...`).
Allowed only if `host:port` is exactly in `egress_allow`. Otherwise 403 and a log line with host:port only.

Model-key relay on :3129 (plain HTTP, binds 0.0.0.0, so reachable from the client's internal and edge networks and the docker host (never through :8080 or the tunnel) and still token-gated; never a path on
:8080, which is what the tunnel exposes): GET and POST only (else 405). The request must carry
`GATE_MODEL_TOKEN` as `Authorization: Bearer`, `x-api-key`, `x-goog-api-key`, `api-key` or query `key`
(else 401 `bad_model_token`). The path must be a model API path:
`^(/v1)?/(chat/completions|completions|embeddings|responses|messages(/count_tokens)?|models(/...)*)$`, with no
`..`, `//` or `%` (else 403 `model_path_not_allowed`). The gate drops every incoming credential header and
the `key` query parameter, sets the real key in the connector's header, and streams the request and
response through to `upstream + path`. Refusals log method, path, status and reason only.

## Factory CLI (`factory.py`, run with `uv run factory.py ...`)

Docker host from `FACTORY_DOCKER_HOST` (env or root `.env`: `ssh://<host>`, or `local` for the Docker on this PC); passed to `docker`
as `DOCKER_HOST`. Keys from env or the git-ignored root `.env`.

* `new-client <id> --name N --hostname H --auth cloudflare-access|clerk|dev (--allow-email E | --allow-domain D)...
  [--app hermes|librechat] [--preset P] [--connector C] [--model M] [--key-ref K | --monthly-budget B] [--base-url U] [--contact C]
  [--cf-team-domain T --cf-aud A] [--clerk-publishable-key P --clerk-secret-ref S [--clerk-jwt-key-ref J]] [--no-lockdown]`:
  `--app` defaults to `hermes`; `--no-lockdown` is refused for LibreChat. `--connector` and `--model` may come from the preset; `--key-ref`
  is for every connector except `gateway`, which needs a budget (flag or preset). Write `clients/<id>/client.yml`, validate (on failure
  delete what it wrote), generate, start; print the gate's port on the docker host and the next steps. Refuses an existing id.
* `generate <id> [--dry-run] [--force]`: render to `data/clients/<id>/` and `data/clients/<id>/applied/`.
* `drift <id>`: Hermes: read `config.yaml` and `SOUL.md` back from the volume and report changes against
  `applied/` (owned keys `model`, `webapp`, `terminal`, `telemetry`, `nous` changed → "changed"; other keys added by Hermes
  → "added", informational). LibreChat: compares `librechat.yaml` only. Exit 1 only on "changed".
* `start|stop|restart <id>`, `status [<id>]`: start = build gate image if missing, create networks and
  volume if missing, remove old containers, create the app (internal net, volume, env) and copy generated
  files in, start it, create the gate (edge net, published `127.0.0.1:<port>:8080`), connect it to the
  internal net, start it; generate a new random app token and a new model-relay token each
  start (memory only). The app is Hermes, or for LibreChat MongoDB first (`fac-<id>-db`), then LibreChat (`fac-<id>-chat`).
  Status = all containers running + `/__gate/health` 200 + an unauthenticated request with the right
  Host gets 401/302 (via `docker exec` in the gate container) + the app answers (`/api/status` for Hermes, `/readyz` for LibreChat;
  until then the state is "starting").
* `logs <id> [--tail N] [--gate|--app]`: `--app` (alias `--hermes`) is the app's containers (Hermes; LibreChat: chat and database).
* `backup <id>`: pause the app's data writer if running (Hermes, or LibreChat's database; sessions are kept), tar the volume from a one-off container
  (pinned image, `--network none`, volume read-only) straight to a temp file, unpause; the archive
  must open and contain `config.yaml` (Hermes) or `WiredTiger` (LibreChat), else it is deleted and the command refuses. Result:
  `data/backups/<id>-<UTC yyyymmdd-HHMMSS>.tar.gz` (git-ignored; it holds the client's chats).
* `restore <id> <file> [--confirm <id>] [--from-other <id>]`: refuses unless the client is stopped and the archive contains
  `config.yaml` or `WiredTiger` (as the company's kind needs) and no absolute or `..` member paths; a file named for another company is
  refused unless `--from-other` names that company; require typing the id; wipe the volume and unpack
  the archive into it. Then `start <id>`.
* `remove-client <id> [--confirm <id>]`: print what goes (and suggest `backup` first); require typing the id (or `--confirm <id>`);
  stop and remove containers, networks and volumes; delete `clients/<id>` and `data/clients/<id>` after
  resolving both paths and refusing anything outside the factory's `clients/` and `data/clients/`.
* Other commands: `list`, `check`, `welcome` (the staff note differs by kind: private accounts, or one shared account), `doctor`, `allow`, `presets`,
  `backups`, `health`, `audit`, `gateway`, `migrate-to-gateway` (below). `uv run factory.py --help` lists them all.

## Checks (each must show a wrong input refused)

* `uv run test_gate.py`: gate in-process against a fake upstream: wrong Host, foreign Origin, no
  credential, expired, wrong audience/instance, bad signature, not allow-listed → refused; valid → reaches
  upstream with the Bearer token and without the browser's credential; websocket relayed and closed at
  expiry; egress allows only listed host:port; dev adapter refuses to start without the env var; model
  relay: wrong/missing token 401, non-model path 403, other methods 405, incoming credentials replaced by
  the real key, not served on :8080.
* `uv run test_factory.py`: schema rejections, connector mapping, no key value in any generated file or
  docker argument, drift, remove-client path guard, refuses a shared key_ref (docker is replaced by a fake).
* `uv run test_invites.py`, `uv run test_admin.py`: the CSV and invitation parsing; the admin page, with docker faked.
* `spike/librechat_e2e.py`: a LibreChat company in a real browser: no login page, private accounts, refusals, no key in LibreChat, no way to
  the internet, backup and restore, restart. `spike/gateway_private.py`: the AI gateway's privacy and retry settings on a throwaway gateway.

## AI gateway connector (`connector: gateway`)

One shared container `fac-gateway` (Bifrost `maximhq/bifrost:v2.9.1`, Apache-2.0) on the docker host, with volume
`fac-gateway-data` (SQLite) and network `fac-gateway-net`. Its admin API is published on the host's
`127.0.0.1:3290` only; the factory reaches it through an SSH tunnel it opens for the length of one call. Admin
login is on (`admin` / `GATEWAY_ADMIN_PASSWORD`, made once by `gateway up`, kept in `.env`).

* Provider keys come from `GATEWAY_<PROVIDER>_KEY` in `.env` (openai, anthropic, gemini, openrouter, groq, mistral,
  xai, deepseek) and exist only in the gateway container. `gateway up` hashes everything the container is made
  from into a label; an unchanged, answering gateway is left running (no dropped calls, spend kept).
* `ai.model` is `<provider>/<model>` (first slash splits; OpenRouter model names keep their own slashes).
  `ai.monthly_budget` is required and above 0; `key_ref` and `base_url` are refused.
* Each company gets one virtual key `fac-<id>`: one monthly budget (`max_limit` = `monthly_budget`, reset `1M`) and one
  provider with `allowed_models` = that model. `gateway key <id>` creates or updates it (an unchanged key is left alone, so
  spend is kept); `remove-client` and `gateway key <id> --delete` delete it. Over budget the gateway answers 402.
* The key value reaches only the company's gate (`GATE_GATEWAY_VK`). The gate's model relay (`:3129`) forwards to
  `http://fac-gateway:8080` and sets the virtual key; the gate also joins `fac-gateway-net`. The app (Hermes or LibreChat) still holds only
  its per-start relay token. Hermes is rendered as `provider: custom`, `api_mode: chat_completions`, like the others.
* Only models the gateway can price count towards the budget.
* Privacy: `disable_content_logging` (no prompt or reply is stored; usage rows only) and `log_retention_days: 30`. It does not remove what an older
  configuration stored.
* A provider error is tried again twice (Bifrost). A streamed call that has sent nothing for 45 s is dropped and made once more by the gate's model
  relay, and that second call may take 240 s before it is refused with 504 `model_stalled` (so a model that thinks for long still works). A reply that goes silent half-way is ended after 120 s. Checked by `spike/gateway_private.py`.
* `migrate-to-gateway <id> --model P/M --budget N`: checks first (not already on the gateway, budget above 0, model form,
  gateway running, provider key present); then rewrites `client.yml` (drops `key_ref` and `base_url`), regenerates,
  restarts, and prints the old `key_ref` name to revoke. A failed generate puts the old `client.yml` back byte for byte.

## Lock-down (Hermes, `settings.lockdown: true`; LibreChat is always locked, see its section)

Three layers, because the agent's own settings must not be changeable by staff:

1. **Hermes `HERMES_MANAGED=true`** (container env): Hermes refuses writes to its own config.
2. **Managed settings volume**: a root-owned volume `fac-<id>-managed` holds `config.yaml` (a copy of the generated `config.yaml`:
   `model`, `webapp`, `terminal`, `telemetry`, `nous`, and `agent` when tools are off), mounted read-only at `/etc/hermes`. Hermes reads it
   over the agent's own `config.yaml`, so the factory's values win. Written by a one-off `--user 0 --network none`
   container at every start; absent when lock-down is off.
3. **Gate refusals** (the only path staff have):
   * REST: `403` for paths under `LOCKED_PATHS` (config, env, credentials, providers, model set, plugins, MCP, gateway
     connections, update, ops, profiles, webhooks, messaging, local models, cloud, tools, delegation, pairing, memory
     reset, skills hub, pty, ssh, and more), matched on the decoded, normalised, lower-cased path at a segment boundary. One read stays
     open: `GET /api/profiles/sessions/sidebar` (the chat list breaks without it).
   * WebSocket JSON-RPC (`tui_gateway`): methods `config.set`, `model.save_key`, `cli.exec`, `reload.mcp`, ... and prefixes
     `plugins.`, `mcp.`, `profiles.`, `vault.` get error `-32001 "locked by your administrator"`. Batches are refused if any call is locked.
   * Slash commands over the socket (`slash.exec`, `command.dispatch`, and text starting `/` in `prompt.submit`,
     `prompt.background`, `prompt.btw`): refused when the name is in `LOCKED_SLASH` (model, provider, config, tools, toolsets, mcp,
     skills, plugins, reload, browser, memory, cron, update, restart, profiles, and others). The name is normalised the way
     Hermes does it (Unicode NFKC, invisible characters dropped, leading spaces and slashes skipped, `@suffix` cut, lower-cased),
     so `/ model`, `//model` and full-width tricks are refused. Chat and `/new /help /clear /reset /retry /undo /compress /usage ...` pass.
   The gate's evidence (Hermes source locations) is in the comment above `LOCKED_SLASH` in `gate/gate.py`.

Limit: a company shares one account, so lock-down is per company, not per person.

## Features -> `agent.disabled_toolsets`

`features: {name: false}` turns a tool group off; absent or `true` is on. Mapping (`FEATURES` in `factory.py`):
terminal -> `terminal`; file -> `file`; web -> `web`, `search`; browser -> `browser`; code_execution -> `code_execution`;
image_gen, memory, skills, vision, delegation, cronjob -> the toolset of the same name. The result is written to
`config.yaml` as `agent: {disabled_toolsets: [...]}` (omitted when nothing is off) and, with lock-down, to the managed file.
`drift` reports a change to `agent.disabled_toolsets`.

## Custom settings -> `SOUL.md`

`custom.company` (key to value) and, for Hermes only, `custom.people` (email to key to value) are appended to the generated `SOUL.md`
under `## Company settings` and `## People`. The people block tells the agent that the account is shared, so it cannot know who
is typing unless told. They are notes for the agent, not enforcement.

## Presets (`presets/<name>.yml`)

Name `^[a-z][a-z0-9-]{0,30}$`. Optional keys, each validated with the same rule as in `client.yml`: `tone`, `features`,
`custom` (company only), `starters` (used by LibreChat companies only), `lockdown`, `connector`, `model`, `monthly_budget`. Unknown keys are refused.
`features` and `lockdown` are ignored for LibreChat companies. `new-client --preset N`
loads and validates the preset first (nothing is written if it is bad), then builds `client.yml`; any flag the user gives wins.
A preset is copied, not linked: editing it later changes nothing already created. Shipped: `general-assistant`, `support-desk`, `sales-team`.

## Backups

`data/backups/<id>-<UTC yyyymmdd-HHMMSS>[-N].tar.gz` (`-2`, `-3` ... for a second backup in the same second; never an overwrite;
written as `.tmp-` then renamed). `--keep N` (N 1 or more) deletes that company's older files beyond the newest N, never the new
one, matched by the exact name pattern per company id. `backup --all` runs every company under its own lock, continues after a
failure and exits 1 if any failed. `backups [<id>]` lists them. Stale `.tmp-` files are not listed.

## Health (`health [--json]`)

One docker call for all containers, one gateway call. Per company: `id, state, port, spend, budget, percent, backup_days, lockdown,
problems[]`. `spend`, `budget`, `percent` are set for gateway companies only. Problems: state `unhealthy` or `starting`, `status unknown`
(docker or the probe failed), invalid `client.yml`, `lock-down off`, no backup for 7+ days or never, `budget 90% used`, `budget spent`,
`gateway unreachable`. A stopped company is not a problem. Exit code 1 if any company has a problem. No secret is in the output.

## Audit (`data/audit.jsonl`)

One JSON object per line, appended in one write: `{"time": "2026-12-16T08:01:10Z", "who": "cli|admin", "command": "...",
"client": "<id>|null", "outcome": "ok|refused|failed", "summary": "<=200 chars, secret-free"}`. Written for `new-client`, `generate`
(not `--dry-run`), `start`, `stop`, `restart`, `allow`, `backup`, `restore`, `remove-client`, `gateway` (not `status`),
`migrate-to-gateway`, and settings saves from the admin page. A refused or failed command is logged with that outcome. Emails appear in
`allow` summaries; secret values never do. If the file cannot be written, the command warns once and goes on. `audit [--tail N] [<id>]`
reads it (unreadable lines skipped).

## Locks and idempotency

* **Company lock** `data/locks/<id>.lock`, created with `O_EXCL`, holding `{pid, command, since}`. Every changing function takes it
  (`start`, `stop`, `restart`, `generate`, `backup`, `restore`, `allow`, settings saves, `migrate`, `remove-client`). A second taker
  is refused at once: `<id> is busy: <command> since <time> (pid N); try again when it finishes`. Re-entrant in the same thread.
* **Tunnel** (`tunnel up|status`): one `fac-tunnel` cloudflared container (image by digest, no published port) on `fac-tunnel-net`, which holds only the
  tunnel and the gates of connected companies; its config sends each hostname to `http://fac-<id>-gate:8080`, the last rule is `http_status:404`.
  Secrets `data/cloudflare/cert.pem` and `tunnel.json` stay in `data/` and are never in an argument, log or audit line; `cert.pem` goes only into a
  throwaway container that is always removed. DNS records are only added (`route dns`, never `--overwrite-dns`): a name that already has one, or is not under the
  domain of the certificate, is reported and not connected. The dev login, a port, `.localhost`, `.ts.net`, `.example` and `.test` are never connected,
  and `start` never joins their gate to `fac-tunnel-net`: a company switched to the dev login goes off the internet at its restart, before the next `tunnel up`.
  A connected company whose `client.yml` stops loading keeps its address as it was, and `tunnel up` ends with 1.
  The container is recreated only when its fingerprint label (config, credentials, image) changes. Runs under the global lock.
* **Factory lock** `data/locks/_global.lock` for port allocation and `gateway up`; callers wait up to 5-15 s, then refuse.
* **Stale lock**: if the holder's pid is no longer running (or the file is unreadable and older than 5 s), the next taker prints
  "took over a stale lock" and removes it. Limit: two takers of one stale file at the same instant can both win; only crash leftovers.
* Read-only commands (`list`, `status`, `health`, `audit`, `logs`, `backups`, `doctor`, `check`) never take a lock.
* **Idempotency**: a command run twice leaves the same end state, and one interrupted half way can be re-run: `new-client` after a failed
  start resumes; `start`/`restart` twice; `allow add` skips people already present; `gateway up` and `gateway key` twice (no budget
  reset); `backup` twice in a second (suffix, no overwrite); `restore` twice; `remove-client` twice. The tests simulate failure at each docker step.

## Admin UI (`admin.py`) security model

* Listens on `127.0.0.1:3100` only. A random token is printed in a one-time link `/?t=<token>`; using it sets a session cookie
  (`admin_session`, HttpOnly) and the token is discarded, so the same link fails the second time.
* Every request: `Host` must be `127.0.0.1:3100` (blocks DNS rebinding); every POST needs the exact `Origin`
  `http://127.0.0.1:3100` and a per-session CSRF token in the form. No session: refused.
* Strict CSP (`default-src 'self'`, `frame-ancestors 'none'`, `form-action 'self'`; `Referrer-Policy: same-origin`, because with `no-referrer`
  browsers send `Origin: null` and every form was refused); the only script is the tiny `/app.js` from the same origin (job progress, the
  Copy button), and every page works without it; no secret value is rendered (env var names only); all output HTML-escaped.
* No database. It calls the same functions as the CLI, under the same locks, and writes the same `client.yml` files; audit lines carry `who: admin`
  (a few commands have the admin's own names: `allow-add`, `allow-remove`, `allow-add-domain`, `backup-all`, `gateway-up`, `gateway-key`,
  `ai-settings`, `settings`).
* One action at a time (stdout is process-wide); long ones run as a job. The job page asks `/job/<id>/state` every second and reloads when it
  changes; "Check again" does the same without JavaScript.
* New company: kind (LibreChat is chosen first), name, hostname, people, sign-in, contact; Advanced settings hold the id, preset, connector, model,
  budget, key name and base URL, and default to the `general-assistant` preset and the gateway. Nothing is created until the draft `client.yml`
  passes the same checks as `factory.load`.
* Pages: `/` companies, `/new`, `/c/<id>` (people; Assistant: model, budget, tone, contact, starters (LibreChat); lock-down and tool switches
  (Hermes only); custom settings; back up / check / stop / restart / remove with the id typed), `/backups`, `/health`, `/audit`,
  `/gateway`, `/job/<id>`, `/job/<id>/state`, `/app.js`.

## Load test

`spike/load_gate.py` (no docker) measures the gate in front of fakes at 1, 10, 50 and 200 sessions; results and limits are in `data/load_gate.md`.
