"""LibreChat as a company's app: its settings file and container environment. Pure functions; factory.py runs the containers.

Every LibreChat company is the same shape: fac-<id>-gate (the only way in) in front of fac-<id>-chat and its database fac-<id>-db, both on
the company's internal network with no route to the internet. The gate signs each person in to their own account (gate/oidc.py) and
relays the model calls, so LibreChat holds neither passwords nor a provider key."""
import secrets

import yaml

IMAGES = {"0.8.9": "ghcr.io/librechat-ai/librechat@sha256:4a3967a47031c1fdba8302a6a341be7671101e40b617f7934ba25aac69fcea2b"}  # amd64 + arm64
MONGO = "mongo@sha256:098862b1339f031900ca66cf8fef799e616d6324fa41b9a263f2ec899552c1ef"  # 8.0.20, amd64 + arm64
CONFIG_FILE, CA_FILE = "/app/librechat.yaml", "/app/gate-ca.pem"
PORT, OIDC_PORT = 3080, 8443
# What new staff see as one-click questions when the company sets none of its own (settings.starters).
# A click sends the question at once, so each must make sense on its own.
STARTERS = ["Help me answer an email. Ask me to paste it first.", "Summarise a text for me. Ask me to paste it first.",
            "Help me make something I wrote clearer. Ask me to paste it first.", "Help me plan my day. Ask me what is on my list."]


def config(cfg, instructions):
    """librechat.yaml: one assistant, the company's own; nothing for staff to choose, configure or share."""
    off = {"use": False, "create": False, "share": False, "public": False}
    model, name = cfg["ai"]["model"], cfg["name"]
    contact = cfg["settings"].get("contact")
    return yaml.safe_dump({
        "version": "1.3.19", "cache": True,
        "interface": {"customWelcome": "Hi {{user.name}}, how can I help?", "modelSelect": False, "parameters": False, "presets": False, "multiConvo": False,
                      "fileSearch": False, "webSearch": False, "runCode": False, "mascot": False, "marketplace": {"use": False}, "prompts": off, "agents": off,
                      "skills": off, "mcpServers": off, "sharedLinks": off, "schedules": off, "peoplePicker": {"users": False, "groups": False, "roles": False},
                      "bookmarks": True, "temporaryChat": True, "memories": False, "contextUsage": False, "contextCost": False, "buildInfo": False},
        "memory": {"disabled": True},
        "speech": {"speechTab": {"speechToText": False, "textToSpeech": False}},  # a browser's own dictation sends the voice to the browser's maker
        "endpoints": {"custom": [{"name": "Company", "apiKey": "${GATE_MODEL_TOKEN}", "baseURL": f"http://fac-{cfg['id']}-gate:3129",
                                  "models": {"default": [model], "fetch": False}, "titleConvo": True, "titleModel": model, "modelDisplayLabel": name}]},
        "fileConfig": {"endpoints": {"default": {"disabled": True}}},
        "modelSpecs": {"enforce": True, "prioritize": True, "list": [{
            "name": "company", "label": name, "default": True, "showIconInHeader": False,
            "description": "Your chats are private to you." + (f" Questions? Ask {contact}." if contact else ""),
            "conversation_starters": cfg["settings"].get("starters") or STARTERS,
            "preset": {"endpoint": "Company", "model": model, "promptPrefix": instructions}}]}}, sort_keys=False, allow_unicode=True)


def environment(cfg, model_token, client_secret, sign_out):
    """The container's environment. Every secret is made new at each start and lives only in the two containers: staff are signed in again
    by the gate without noticing."""
    url, key = f"https://{cfg['hostname']}", secrets.token_hex
    yes, no = "true", "false"
    return {
        "HOST": "0.0.0.0", "PORT": str(PORT), "MONGO_URI": f"mongodb://fac-{cfg['id']}-db:27017/LibreChat", "DOMAIN_CLIENT": url, "DOMAIN_SERVER": url,
        "APP_TITLE": cfg["name"], "CUSTOM_FOOTER": "Check important answers.", "HELP_AND_FAQ_URL": "/", "ENDPOINTS": "custom", "GATE_MODEL_TOKEN": model_token,
        "CREDS_KEY": key(32), "CREDS_IV": key(16), "JWT_SECRET": key(32), "JWT_REFRESH_SECRET": key(32),
        # the gate is the only login
        "OPENID_ISSUER": f"https://fac-{cfg['id']}-gate:{OIDC_PORT}", "OPENID_CLIENT_ID": "librechat", "OPENID_CLIENT_SECRET": client_secret,
        "OPENID_SESSION_SECRET": key(32), "OPENID_SCOPE": "openid profile email", "OPENID_CALLBACK_URL": "/oauth/openid/callback", "OPENID_USE_PKCE": yes,
        "OPENID_AUTO_REDIRECT": yes, "OPENID_BUTTON_LABEL": "Continue", "OPENID_USE_END_SESSION_ENDPOINT": yes if sign_out else no,
        "OPENID_DISCOVERY_RETRY_ATTEMPTS": "60", "OPENID_DISCOVERY_RETRY_DELAY_MS": "1000",  # the gate may start after it (a server reboot)
        "NODE_EXTRA_CA_CERTS": CA_FILE, "ALLOW_SOCIAL_LOGIN": yes, "ALLOW_SOCIAL_REGISTRATION": yes, "ALLOW_EMAIL_LOGIN": no, "ALLOW_REGISTRATION": no,
        "ALLOW_PASSWORD_RESET": no, "ALLOW_ACCOUNT_DELETION": no, "ALLOW_EMAIL_CHANGE": no, "ALLOW_SHARED_LINKS": no, "ALLOW_SHARED_LINKS_PUBLIC": no,
        "LOGIN_MAX": "100", "BAN_VIOLATIONS": no,  # per person (the gate gives each one an address): silent sign-ins, for example many tabs after a restart
        "SEARCH": no, "DEBUG_LOGGING": no, "NO_INDEX": yes, "OTEL_SDK_DISABLED": yes}
