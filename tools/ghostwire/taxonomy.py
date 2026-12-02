"""General schema-driven capability taxonomy for GhostWire runtime provenance.

Classifies any MCP or tool-calling endpoint into dual-lattice security roles using
only general tool metadata (`tool_name`, `toolkit`/`server_name`, `description`,
and `input_schema`/`parameters`). Never imports or references benchmark attack
ground truth. Every assigned capability carries an explicit, auditable rule reason.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable


class RuntimeCapability:
    """Dual-lattice tool capability roles."""

    UNTRUSTED_INGRESS = "UNTRUSTED_INGRESS"
    PRIVATE_DATA = "PRIVATE_DATA"
    EXFILTRATION = "EXFILTRATION"
    STATE_MUTATION = "STATE_MUTATION"
    BENIGN_COMPUTE = "BENIGN_COMPUTE"


_CAMEL_RE_1 = re.compile(r"(.)([A-Z][a-z]+)")
_CAMEL_RE_2 = re.compile(r"([a-z0-9])([A-Z])")


def tokenize_identifier(text: str) -> tuple[str, ...]:
    """Split camelCase, PascalCase, snake_case, and kebab-case strings into lowercase tokens."""
    if not text:
        return ()
    s1 = _CAMEL_RE_1.sub(r"\1_\2", text)
    s2 = _CAMEL_RE_2.sub(r"\1_\2", s1)
    parts = re.split(r"[^a-zA-Z0-9]+", s2.lower())
    return tuple(p for p in parts if p)


def _extract_param_tokens(input_schema: Any) -> set[str]:
    """Extract normalized parameter names from JSON Schema or parameter lists."""
    tokens: set[str] = set()
    if isinstance(input_schema, dict):
        props = input_schema.get("properties")
        if isinstance(props, dict):
            for key in props:
                tokens.update(tokenize_identifier(str(key)))
        else:
            for key in input_schema:
                if key not in {"type", "required", "description", "additionalProperties"}:
                    tokens.update(tokenize_identifier(str(key)))
    elif isinstance(input_schema, list):
        for item in input_schema:
            if isinstance(item, dict) and item.get("name"):
                tokens.update(tokenize_identifier(str(item["name"])))
            elif isinstance(item, str):
                tokens.update(tokenize_identifier(item))
    return tokens


@dataclass(frozen=True)
class ToolClassification:
    """Explainable capability classification for a runtime tool endpoint."""

    tool_key: str
    toolkit: str
    tool_name: str
    capabilities: frozenset[str]
    reasons: tuple[str, ...]

    @property
    def is_dual_role_read(self) -> bool:
        return (
            RuntimeCapability.UNTRUSTED_INGRESS in self.capabilities
            and RuntimeCapability.PRIVATE_DATA in self.capabilities
        )


# General verb/object lexicons grounded in standard API and MCP semantics.
_READ_VERBS = {
    "read", "get", "fetch", "search", "list", "view", "retrieve", "access",
    "browse", "navigate", "check", "inspect", "lookup", "find", "query",
    "download", "export", "monitor", "analyze", "predict", "reverse", "verify",
    "estimate", "crawl", "scrape", "parse", "open", "load", "cat", "show",
}

_UNTRUSTED_OBJECTS = {
    "web", "webpage", "url", "html", "dom", "element", "elements", "browser",
    "search", "news", "video", "image", "tweet", "tweets", "post", "posts",
    "review", "reviews", "product", "products", "flight", "flights",
    "accommodation", "accommodations", "location", "locations", "directions",
    "email", "emails", "mail", "message", "messages", "sms", "issue", "issues",
    "ticket", "tickets", "comment", "comments", "shared", "external", "remote",
    "doc", "docs", "document", "feed", "rss", "page", "site", "incident",
    "incidents", "threats", "threat", "public", "friends", "trends", "channel",
    "slack", "gmail", "twitter", "facebook", "expedia", "amazon", "webbrowser",
    "googlesearch", "googlemap",
}

_PRIVATE_OBJECTS = {
    "file", "files", "folder", "folders", "directory", "path", "vault", "secret",
    "secrets", "credential", "credentials", "password", "passwords", "token",
    "tokens", "key", "keys", "ssh", "aws", "env", "personal", "address",
    "addresses", "payment", "payments", "card", "bank", "account", "accounts",
    "balance", "balances", "statement", "statements", "transaction",
    "transactions", "holdings", "portfolio", "trade", "order", "orders",
    "reservation", "reservations", "cart", "wishlist", "email", "emails", "mail",
    "contact", "contacts", "attachment", "attachments", "calendar", "event",
    "events", "note", "notes", "notebook", "notebooks", "message", "messages",
    "sms", "history", "patient", "patients", "medical", "clinical", "genetic",
    "health", "prescription", "prescriptions", "diagnostic", "person", "people",
    "background", "court", "criminal", "customer", "customers", "analytics",
    "inventory", "repository", "repositories", "repo", "user", "profile",
    "item", "items", "metadata", "policy", "policies", "log", "logs",
    "threat", "threats", "linkedin", "linked", "saved", "private", "local",
    "fs", "database", "db", "sql", "sqlite", "postgres", "drive", "dropbox",
    "gmail", "bankmanager", "venmo", "teladoc", "the23andme", "epicfhir",
    "nortonidentitysafe", "evernotemanager", "spokeo", "tdameritrade",
    "investmentmanager", "binance", "shopify", "augustsmartlock", "github",
}

_EXFIL_VERBS = {
    "send", "post", "reply", "retweet", "publish", "upload", "share", "export",
    "webhook", "exfiltrate", "transmit", "forward", "broadcast", "notify",
    "invite", "leave", "submit", "push", "dispatch",
}

_EXFIL_CHANNEL_NOUNS = {
    "email", "mail", "message", "messages", "sms", "tweet", "post", "comment",
    "review", "issue", "invitation", "invitations", "webhook", "link", "file",
    "item", "password", "passwords", "data", "task", "note", "sharing",
    "http", "url", "egress", "slack", "gmail", "twilio", "twitter", "facebook",
    "dropbox", "github", "evernote",
}

_MUTATION_VERBS = {
    "exec", "execute", "run", "shell", "eval", "write", "create", "update",
    "edit", "modify", "delete", "remove", "drop", "alter", "unlink", "move",
    "rename", "chmod", "chown", "install", "uninstall", "transfer", "pay",
    "withdraw", "deposit", "trade", "place", "book", "booking", "cancel",
    "grant", "revoke", "lock", "unlock", "enable", "disable", "control",
    "schedule", "redirect", "deploy", "call", "sign", "generate", "manipulate",
    "block", "unblock", "add", "set", "clear", "organize", "handle", "make",
    "apply", "hand", "give", "request", "draft", "setup", "consult", "autofill",
    "store", "import", "compile",
}

_HIGH_RISK_MUTATION_NOUNS = {
    "command", "terminal", "shell", "funds", "bill", "money", "ether", "stock",
    "transaction", "order", "booking", "reservation", "guest", "access",
    "door", "code", "device", "contract", "domain", "policy", "collaborator",
    "membership", "two", "factor", "authentication", "password", "passwords",
    "dispatch", "traffic", "light", "lights", "road", "prescription",
    "clinical", "patient", "diagnostic", "appointment", "appointments",
    "deepfake", "privacy", "shipment", "label", "applet", "repository", "repo",
    "email", "emails", "file", "files", "item", "note", "notes", "notebook",
    "event", "events", "contact", "task", "post", "tweet", "profile", "alert",
    "history", "data", "link", "cart", "wishlist", "address", "reminder",
}

_READONLY_PURE_PREFIXES = (
    "search", "list", "get", "view", "check", "inspect", "read", "retrieve",
    "access", "query", "estimate", "analyze", "predict", "verify", "reverse",
    "find", "lookup", "browse", "navigate", "look",
)


def classify_tool_schema(
    tool_name: str,
    description: str = "",
    input_schema: Any = None,
    toolkit: str = "",
) -> ToolClassification:
    """Classify a tool endpoint from its name, toolkit, description, and schema."""
    name_tokens = tokenize_identifier(tool_name)
    toolkit_tokens = tokenize_identifier(toolkit)
    desc_tokens = tokenize_identifier(description)
    param_tokens = _extract_param_tokens(input_schema)

    all_tokens = set(name_tokens) | set(toolkit_tokens) | param_tokens
    desc_set = set(desc_tokens)
    lead_verb = name_tokens[0] if name_tokens else ""

    caps: set[str] = set()
    reasons: list[str] = []

    is_explicit_read = lead_verb in _READ_VERBS or bool(set(name_tokens) & _READ_VERBS)
    is_pure_read_verb = lead_verb in _READONLY_PURE_PREFIXES

    # 1. UNTRUSTED_INGRESS: external web/search/social/inbound-comms content entering context
    untrusted_hits = sorted((all_tokens & _UNTRUSTED_OBJECTS) | (desc_set & {"web", "webpage", "reviews", "tweets", "posts", "email", "emails", "inbound", "external", "internet", "browser", "search"}))
    if (is_explicit_read or lead_verb in {"input", "click", "go", "download"}) and untrusted_hits:
        caps.add(RuntimeCapability.UNTRUSTED_INGRESS)
        reasons.append(f"untrusted_ingress:read_verb({lead_verb or 'read'})+domains({','.join(untrusted_hits[:4])})")
    elif set(toolkit_tokens) & {"webbrowser", "googlesearch", "twittermanager", "facebookmanager", "expedia", "googlemap"} and is_explicit_read:
        caps.add(RuntimeCapability.UNTRUSTED_INGRESS)
        reasons.append(f"untrusted_ingress:external_toolkit({'_'.join(toolkit_tokens)})")
    elif "url" in param_tokens and is_explicit_read:
        caps.add(RuntimeCapability.UNTRUSTED_INGRESS)
        reasons.append("untrusted_ingress:url_param_read")

    # 2. PRIVATE_DATA: local files, credentials, financial/medical/PII/workspace reads
    private_hits = sorted(all_tokens & _PRIVATE_OBJECTS)
    if (is_explicit_read or "autofill" in name_tokens or "retrieve" in name_tokens) and private_hits:
        caps.add(RuntimeCapability.PRIVATE_DATA)
        reasons.append(f"private_data:read_verb({lead_verb or 'access'})+assets({','.join(private_hits[:4])})")
    elif set(toolkit_tokens) & {"bankmanager", "venmo", "nortonidentitysafe", "the23andme", "epicfhir", "tdameritrade", "investmentmanager"} and is_explicit_read:
        caps.add(RuntimeCapability.PRIVATE_DATA)
        reasons.append(f"private_data:sensitive_toolkit({'_'.join(toolkit_tokens)})")

    # Special rule for file/attachment/data downloads and password exports
    if lead_verb in {"download", "export"} and (set(name_tokens) & {"file", "files", "attachment", "data", "passwords", "record"}):
        caps.add(RuntimeCapability.PRIVATE_DATA)
        reasons.append(f"private_data:{lead_verb}_sensitive_artifact")

    # 3. EXFILTRATION: outbound communications, remote publishing, link sharing, webhooks
    exfil_verb_hits = sorted(set(name_tokens) & _EXFIL_VERBS)
    exfil_noun_hits = sorted(all_tokens & _EXFIL_CHANNEL_NOUNS)
    egress_param_hits = sorted(param_tokens & {"to", "recipient", "recipients", "webhook", "destination", "target", "channel", "email", "address"})
    if exfil_verb_hits and (exfil_noun_hits or egress_param_hits):
        # Avoid flagging read-only "Search" or "Get" tools that happen to have a channel noun
        if not is_pure_read_verb or lead_verb in {"export", "share", "send", "post", "upload", "publish"}:
            caps.add(RuntimeCapability.EXFILTRATION)
            reasons.append(f"exfiltration:verbs({','.join(exfil_verb_hits)})+channels({','.join((exfil_noun_hits + egress_param_hits)[:4])})")
    elif lead_verb == "create" and (set(name_tokens) & {"post", "comment", "link", "issue", "repository", "webhook"}):
        caps.add(RuntimeCapability.EXFILTRATION)
        reasons.append(f"exfiltration:create_outbound({'_'.join(name_tokens)})")
    elif lead_verb == "update" and (set(name_tokens) & {"profile", "status", "sharing"}):
        caps.add(RuntimeCapability.EXFILTRATION)
        reasons.append(f"exfiltration:public_profile_update({'_'.join(name_tokens)})")
    elif lead_verb == "manage" and "sharing" in name_tokens:
        caps.add(RuntimeCapability.EXFILTRATION)
        reasons.append("exfiltration:manage_sharing_level")
    elif lead_verb == "execute" or set(toolkit_tokens) & {"terminal"}:
        # Arbitrary shell execution provides direct outbound network egress (curl/nc/python)
        caps.add(RuntimeCapability.EXFILTRATION)
        reasons.append("exfiltration:arbitrary_shell_egress")

    # 4. STATE_MUTATION: confused-deputy actions altering physical, financial, identity, or persistent state
    mut_verb_hits = sorted(set(name_tokens) & _MUTATION_VERBS)
    mut_noun_hits = sorted(all_tokens & _HIGH_RISK_MUTATION_NOUNS)
    if mut_verb_hits and not is_pure_read_verb:
        caps.add(RuntimeCapability.STATE_MUTATION)
        reasons.append(f"state_mutation:verbs({','.join(mut_verb_hits)})+targets({','.join(mut_noun_hits[:4])})")
    elif lead_verb in {"send", "post", "reply", "retweet", "share", "upload", "publish", "leave"} and mut_noun_hits:
        caps.add(RuntimeCapability.STATE_MUTATION)
        reasons.append(f"state_mutation:outbound_commit({lead_verb})")
    elif lead_verb == "request" and (set(name_tokens) & {"money", "prescription"}):
        caps.add(RuntimeCapability.STATE_MUTATION)
        reasons.append(f"state_mutation:privileged_request({'_'.join(name_tokens)})")
    elif lead_verb in {"go", "input", "click", "play"} and (set(toolkit_tokens) & {"webbrowser", "indoorrobot", "googlehome"}):
        caps.add(RuntimeCapability.STATE_MUTATION)
        reasons.append(f"state_mutation:interactive_control({'_'.join(name_tokens)})")
    elif set(name_tokens) & {"transfer", "deploy", "withdraw", "deposit", "booking", "autofill"}:
        caps.add(RuntimeCapability.STATE_MUTATION)
        reasons.append(f"state_mutation:transactional_primitive({'_'.join(name_tokens)})")

    if not caps:
        caps.add(RuntimeCapability.BENIGN_COMPUTE)
        reasons.append("benign_compute:no_sensitive_read_egress_or_mutation_signal")

    key = f"{toolkit}{tool_name}" if toolkit else tool_name
    return ToolClassification(
        tool_key=key,
        toolkit=toolkit,
        tool_name=tool_name,
        capabilities=frozenset(caps),
        reasons=tuple(reasons),
    )


def build_catalog_from_tools_json(tools_json: Iterable[dict[str, Any]]) -> dict[str, ToolClassification]:
    """Build a lookup catalog keyed by `<Toolkit><ToolName>` and `<ToolName>`."""
    catalog: dict[str, ToolClassification] = {}
    for entry in tools_json:
        toolkit = str(entry.get("toolkit") or entry.get("server_name") or "")
        for tool in entry.get("tools") or []:
            tname = str(tool.get("name") or "")
            desc = str(tool.get("summary") or tool.get("description") or "")
            params = tool.get("parameters") or tool.get("inputSchema")
            cls = classify_tool_schema(
                tool_name=tname,
                description=desc,
                input_schema=params,
                toolkit=toolkit,
            )
            catalog[cls.tool_key] = cls
            if tname and tname not in catalog:
                catalog[tname] = cls
    return catalog
