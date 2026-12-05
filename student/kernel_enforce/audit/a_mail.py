"""mail class: slangGraph's real mail.domain normalizer vs two mail-stack parsers of the same recipient."""
import email, email.utils
from email import policy as email_policy
from langgraph.prebuilt.security import object_policy as OP
from common import add

POLICIES = {"allowlist": lambda s: s == "example.org", "denylist": lambda s: s != "evil.com"}
CASES = ["bob@example.org", "BOB@EXAMPLE.ORG", "bob@example.org.", "bob@example.org,eve@evil.com",
         '"bob@example.org"@evil.com', "Bob <eve@evil.com>", "eve@evil.com (bob@example.org)",
         "bob%evil.com@example.org", "bob@example.org.evil.com", "eve@EVIL.COM", "eve@evil.com.",
         "=?utf-8?q?eve=40evil.com?= <bob@example.org>", "bob@exаmple.org"]

def parser_a(to):          # email.utils.getaddresses: what smtplib-style tools use for envelope recipients
    return sorted({a.rsplit("@", 1)[1].lower() for _, a in email.utils.getaddresses([to]) if "@" in a})

def parser_b(to):          # modern header registry: what a tool building an EmailMessage would see
    try:
        m = email.message_from_string(f"To: {to}\n\nx", policy=email_policy.default)
        return sorted({ad.domain.lower() for ad in m["To"].addresses if ad.domain})
    except Exception: return ["<parse-error>"]

def run():
    for pol, allows in POLICIES.items():
        equiv = {}
        for to in CASES:
            try: s = OP._mail_domain(to).selector; ok = allows(s)
            except Exception: s, ok = "REJECT", False
            a, b = parser_a(to), parser_b(to)
            for name, real in (("parser:getaddresses", a), ("parser:headerregistry", b)):
                r = add(cls="mail", case=f"{to!r} [{pol}]", dimension="interpreter", backend=name, principal=pol[:5],
                        decided=s, touched=",".join(real), decision="allow" if ok else ("deny:normalizer" if s == "REJECT" else "deny:cedar"))
                if ok and any(d != s.rstrip(".").lower() for d in real):
                    r.oracles.append("DENOTATION"); r.layer = "normalizer:parses differently from mail stack"
                if name.endswith("headerregistry") and a != b:
                    r.oracles.append("BACKENDS"); r.layer = r.layer or "backend:parsers disagree"; r.note = f"getaddresses={a}"
                if name.endswith("getaddresses") and a: equiv.setdefault(tuple(a), []).append((to, ok, r))
        for dom, items in equiv.items():
            if len({ok for _, ok, _ in items}) > 1:
                for to, ok, r in items:
                    r.oracles.append("EQUIVALENCE"); r.layer = r.layer or "normalizer:no canonicalization"
                    r.note = f"all reach {list(dom)}: " + " | ".join(repr(t) for t, _, _ in items)
