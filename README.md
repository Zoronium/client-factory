# Client factory

Give each client, team or family their own private AI chat on your own server. The chat app has **no route to the internet and no
AI key**. A small gate in front of it holds the key, checks who may come in, and is the only way in or out.

![A chat in which the stand-in model explains the path the message took](docs/chat.png)

## Try it: one command, no account, no AI key

You need [Docker](https://docs.docker.com/get-docker/) (running) and [uv](https://docs.astral.sh/uv/). In this folder:

```
uv run demo.py
```

The first run downloads about 1.4 GB of images (they need about 6 GB of disk). That took 10 minutes on our line; after that a
start takes about 20 seconds. It starts one company with two people, tries to break out of its own sandbox, and prints two links:

```
Ready in 22 s. Now trying to break out of it:
  OK   The chat app cannot reach the internet (the gate can)
  OK   The chat app does not hold the AI key (the gate does)
  OK   The model refuses the app without its token (its own token is accepted)
  OK   A person who is not on the list is refused (Sam is let in)

Chat:   http://demo.localhost:3790   (choose Sam or Lee)
Admin:  http://127.0.0.1:3100/?t=...   (this link works once)
```

The part in brackets is the control: the same thing, done where it must work. Without it, a broken test would look like a safe result.

A stand-in model answers, so it costs nothing. For a real one, give any OpenAI-compatible address; it asks for the key and does not save it to a file:

```
uv run demo.py --base-url https://openrouter.ai/api/v1 --model <model name>
```

Ctrl+C removes everything except the downloaded images.

## How it works

```
person --> gate --> chat app --> database      one set per company, on a network with no way out
            ^           |
            |           v   a token made at each start
            '------ gate's model relay --> AI provider (the real key is added here)
```

* **Sign-in happens once, at the gate.** Cloudflare Access or Clerk says who you are; the gate checks a list of people on every request, then
  signs you in to your own account in the chat app. Take someone off the list and they are out within seconds.
* **The chat app is assumed to be breakable.** If someone takes it over, they get that one company's chats. They do not get your AI key or the
  other companies. The token it holds works only at that company's gate, and only for model calls, so the AI provider is the one place left that it
  can send text to.
* **One company is one set of containers and one settings file.** Adding, backing up, restoring and removing a company are one command each.

The chat app is [LibreChat](https://github.com/danny-avila/LibreChat), unchanged and pinned by digest. A company can have
[Hermes Agent](https://github.com/NousResearch/hermes-agent) instead, an agent that uses tools; there the whole company shares one account.

## Why not one LibreChat with many users?

Often that is the right choice, and simpler: if everyone belongs to one organisation, use it. This is for people who run AI for **several
organisations that must not share a database**, such as an agency with clients. The price is memory: an idle company takes about 0.5 GB.

## What it does not protect you from

* **The AI provider sees the messages.** The gate protects the key and the network, not the text you send to the model.
* **Containers share one kernel.** A kernel exploit gets out. For hostile tenants, use a virtual machine each.
* **The gate is our own code**, about 1,400 lines of Python with 600 checks. It has had no professional audit.
* **Whoever runs the server can read everything on it**, chats included.
* Clerk works with development keys only for now. The demo's sign-in is a list of two names, for your own computer only.

## Run it for real

`SETUP.md` has every step: a server you reach by SSH, a domain on Cloudflare, sign-in, and the first company. After that, use the command line or
the admin page, which listens only on your own computer:

```
uv run factory.py --help
uv run admin.py
```

![The admin page with four companies, their state and their spending](docs/admin.png)

## Files

| Path | What it is |
|---|---|
| `demo.py` | The demo above. `--check` runs only the break-out attempts and exits 1 if one gets through |
| `gate/` | The gate: login, list of people, model relay, way out. **Read this first if you care about the security** |
| `factory.py` | The command line: companies, backups, health, budgets, tunnel |
| `admin.py`, `invites.py` | The admin page (no JavaScript needed); lists of people and invitations |
| `librechat.py`, `presets/`, `skills/` | How a company's chat app is set up |
| `SETUP.md`, `SPEC.md` | Running it, step by step; how it is built |
| `docs/CASE_STUDY.md` | Why it is built this way, and what broke on the way |

## Tests

```
uv run test_gate.py
uv run test_factory.py
uv run test_admin.py
uv run test_invites.py
uv run demo.py --check
```

All of them pass on Windows 10 and on Linux (Alpine, x86); macOS is not tested. Only the last one needs Docker. `uv run spike/librechat_e2e.py` uses a company as two people in a real browser (Microsoft Edge).

## Licence

MIT, see `LICENSE`. LibreChat, MongoDB, Hermes Agent and Bifrost are downloaded from their makers and have their own licences.
