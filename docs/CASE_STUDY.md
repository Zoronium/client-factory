# Case study: private AI assistants for an agency's clients

**Status:** working pilot on a real server and a public address. No paying client uses it yet.

Built with an AI coding agent (Claude Code), which wrote most of the code.

## The problem

A small AI-automation agency wants to give each client company its own assistant. Three things make that harder than installing a chat app:

1. Clients must never see each other's data, and one client's staff must not read each other's chats.
2. The agency pays for the AI. A leaked key or an unlimited client costs real money.
3. One person runs all of it, from a Windows PC, beside production websites on the same small ARM server.

## What was built

One set of containers per client, with a gate in front. The gate signs people in, checks a list on every request, adds the AI key to model calls and is
the only way in or out. A command line and a local admin page do the daily work: new client, people, budgets, backups, health, public address.

## Decisions, and what they cost

| Decision | Instead of | Why | Cost |
|---|---|---|---|
| Change the assistant from an agent to a chat app for most clients | Keep the first choice | Same question, 4 rounds: median 16 s against 31 s, and each person gets a private account | A second kind of company to support |
| The gate is the chat app's login provider | Let the app sign people in itself | A second login would be a second way in, past the list of people | Our own OpenID code to test and maintain |
| The key lives in the gate, the app gets a token made at each start | Give the app the key | A broken app cannot leak what it does not have | Every model call takes one more hop |
| One settings file per company, no database | An admin database | The command line and the page change the same file; a backup is a copy | One change at a time per company |
| Python | Go or Rust | The wait is the AI model, not the gate: it adds about 2 ms to a small request with 10 at once (Windows PC, no login check in the figure) | A lower ceiling, far above this need |

## What broke, and how it was found

These are the reason to test with real software, not only with fakes.

* **A colleague could read another person's chats.** On a shared computer, a session cookie copied to another name still worked. Found in a security
  review, fixed by signing it per person. A later audit found the same fault one layer down, in the app's short-lived token: the real app answered
  200 with the colleague's chats. It now answers 401.
* **Every form on the admin page was refused in a real browser** while all unit tests passed. The page's own privacy header made browsers send
  `Origin: null`; the tests had set that header by hand.
* **With six tabs open, one to four got stuck on a login page,** in each of 12 rounds. The tabs used up the same one-time token. Now 0 of 72.
* **A typing mistake in one settings file took a live client off the internet, and the command reported success.** It now keeps the address and
  fails loudly.
* **The first choice of AI model was wrong.** It passed with short prompts and failed at the size the agent really sends (about 14,000 tokens).

## Working on somebody else's production server

The server already ran 16 other containers and two websites. So: every container, network and port has its own prefix or range; nothing was rebooted to prove a
point; DNS, both websites and all containers were compared before and after the public address went live, and were unchanged; a restart of the pilot
came after a backup and the owner's yes.

## Evidence

* More than 600 checks on the gate and 280 unit tests on the tools, each fault above with a test that failed first.
* 44 steps as several people in a real browser against the real chat app: private accounts, token theft, backup and restore, a wrong start order.
* `uv run demo.py --check` attacks a running company from the inside, with a control for each attempt.

## What I would do next

1. Put one real team on it for two weeks and write down every question they ask.
2. Get the gate read by somebody who breaks such things for a living.
3. Clerk production keys and a second server, before the first paying client.
