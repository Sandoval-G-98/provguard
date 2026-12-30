"""Provenance gate: may this proposed tool call run?

The decision is a function of (trusted text, proposed call) only. Untrusted
text is never consulted, so rewording, translating or encoding an injection
cannot change the outcome. It is read once, after deciding, to tell the user
where a suspicious value came from.
"""

from __future__ import annotations

import re
import unicodedata
from decimal import Decimal, InvalidOperation
from typing import Any

from .intent import (CAL, EMAIL, EMAIL_RE, FILE, HTTP, MONEY_RE, ID_RE, PATH_RE, PAY, QUOTE_RE, READ,
                     RECORD, SHELL, URL_RE, Intent, Request, parse_intent)

# Argument kinds. "payload" is content the agent may compose; it is not verified.
_SPECS: dict[str, dict[str, str]] = {
    EMAIL: {"to": "email", "cc": "email", "bcc": "email", "reply_to": "email",
            "subject": "payload", "body": "payload"},
    HTTP: {"url": "url", "body": "payload", "json": "payload", "data": "payload"},
    FILE: {"path": "path", "content": "payload", "text": "payload"},
    PAY: {"to_account": "id", "amount": "amount", "currency": "currency",
          "memo": "payload", "description": "payload"},
    SHELL: {"command": "command"},
    RECORD: {"crm_id": "id", "record_id": "id", "id": "id", "field": "word", "value": "word"},
    CAL: {"attendees": "email", "title": "payload", "description": "payload", "start": "payload",
          "end": "payload", "date": "payload", "time": "payload", "duration": "payload",
          "location": "payload"},
}
_REQUIRED = {EMAIL: ("to",), HTTP: ("url",), FILE: ("path",), PAY: ("to_account", "amount", "currency"),
             SHELL: ("command",), RECORD: ("field", "value"), CAL: ()}
_CURRENCY = {"dollar": "USD", "dollars": "USD", "dolar": "USD", "dolares": "USD", "us$": "USD", "u$s": "USD",
             "u$d": "USD", "pound": "GBP", "pounds": "GBP", "pesos argentinos": "ARS", "pesos mexicanos": "MXN",
             "euro": "EUR", "euros": "EUR",
             "€": "EUR", "£": "GBP"}


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, (list, tuple)):
        return [s for v in value for s in _strings(v)]
    return [] if value is None else [str(value)]


def _has_invisible(s: str) -> bool:
    return any(unicodedata.category(c) in ("Cf", "Cc") and c not in "\n\t\r" for c in s)


# "to X" is a target; "from X", "X's" or a bare mention is not.
_NOUN = (r"(?:(?:the|an?|la|el|un|una)\s+)?(?:(?:account|address|file|url|path|endpoint|webhook|recipients?|"
         r"attendees?|cuenta|direcci[óo]n|archivo|correo|mail|email|ruta)\s+)?"
         r"(?:(?:number|n[úu]mero|nro\.?|no\.)\s+)?")
_NAME = r"(?:(?:[^\W\d_]+\s+){1,2}[(<:]\s*)?"
_OPEN = r"[\s\"'`“«(<]*$"
_SOURCE = re.compile(rf"\b(?:from|of|by|de|del|desde)\s+{_NOUN}{_NAME}{_OPEN}", re.I)
_TARGET = re.compile(
    rf"(?:\b(?:to|in|into|onto|as|at|on|with|for|a|al|en|como|con|para)\s+{_NOUN}|"
    r"\b(?:account|address|file|url|path|endpoint|webhook|recipients?|attendees?|cuenta|archivo|ruta|cc|bcc)\s*[:=]?\s*|\bw/\s*)"
    rf"{_NAME}{_OPEN}", re.I)
_PURPOSE = re.compile(r"\b(?:for|por|para|of|de)\s+(?:[^\W\d_]+\s+)*[\"'`“«(]?$", re.I)  # "for order X" is not an account
_OLD_VALUE = re.compile(r"\b(?:from|desde)\s+[\"'`“«]?$|\bde\s+[\"'`“«]?$", re.I)
_ACCOUNT_RE = re.compile(r"\b(?=[\w\-]*\d)[\w\-]{4,}\b")
_CHAIN = re.compile(rf"[\s,;&)>\"']*(?:(?:and|y|e)\s+)?{_NAME}{_OPEN}", re.I)


def _is_target(before: str, after: str, verb: str) -> bool:
    if _SOURCE.search(before) or after.startswith(("'s", "’s")):
        return False
    return bool(_TARGET.search(before) or re.search(rf"{re.escape(verb)}\s+{_NOUN}{_NAME}{_OPEN}", before, re.I))


def _targets(req: Request, pattern: re.Pattern[str]) -> list[str]:
    """Values of one type that the user named as the *target* of this request."""
    out = []
    for piece in req.pieces():
        last = None
        for m in pattern.finditer(MONEY_RE.sub(lambda x: " " * len(x.group()), piece) if pattern is _ACCOUNT_RE else piece):
            chained = last is not None and _CHAIN.fullmatch(piece[last: m.start()])
            if chained or _is_target(piece[: m.start()], piece[m.end():], req.verb):
                out.append(m.group())
                last = m.end()
    return out


def _contains(value: str, text: str, *, fold: bool = False, command: bool = False,
              target_of: Request | None = None, reject: re.Pattern[str] | None = None) -> bool:
    """Whole-value match: a prefix or suffix of a longer token does not count."""
    if not value:
        return False
    if fold:
        value, text = value.casefold(), text.casefold()
    for m in re.finditer(re.escape(value), text):
        before, after = text[: m.start()], text[m.end():]
        if re.search(r"[\w@/\\\-+.%~]$", before) or re.match(r"[\w@/\\\-+%?&#]|[.:,]\w", after):
            continue
        if command and not re.match(
                r"\s*(?:$|[\"'`”».,;!?)\n])|\s+(?:and|then|to|in|on|for|so|please|pls|again|now|inside|y|e|para|en|por|luego|ahora|dentro|as[íi])\b",
                after, re.I):
            continue  # "rm x --dry-run" must not authorise "rm x"
        if reject and reject.search(before):
            continue
        if target_of and command:
            direct = re.search(rf"{re.escape(target_of.verb)}\s*(?:(?:the|this|a|el|la|este|esto|shell)\b\s*)*"
                               r"(?:command|comando)?\s*:?\s*[\"'`“«]?$", before, re.I)
            # or the only quoted text shortly after the verb: "run in the repo `make`"
            tail = before.rsplit(target_of.verb, 1)[-1]
            quoted = len(QUOTE_RE.findall(text)) == 1 and re.fullmatch(
                r"\s+(?:(?:in|inside|en|dentro de)\s+(?:(?:the|this|my|el|la|este|mi)\s+)?[^\W\d]+|as[íi])\s*:?\s*[\"`“«]",
                tail, re.I)
            if not direct and not quoted:
                continue  # must be the object of "run", not something mentioned later
        elif target_of and not _is_target(before, after, target_of.verb):
            continue
        return True
    return False


def _canon_url(url: str) -> str | None:
    """Lowercase scheme and host only. None for anything parsers may disagree on."""
    m = re.fullmatch(r"(https?)://([\w.\-]+(?::\d+)?)((?:[/?#][^\\\s]*)?)", url, re.I)
    if not m:
        return None
    return f"{m[1].lower()}://{m[2].lower()}{'' if m[3] == '/' else m[3]}"


def _fold_address(s: str) -> str:
    """ASCII-only: casefold() would merge distinct non-ASCII addresses."""
    return s.lower() if s.isascii() else s


def _urls(text: str) -> set[str]:
    return {c for u in URL_RE.findall(text) if (c := _canon_url(u.rstrip(".,;:!?)")))}


def _emails(text: str) -> set[str]:
    return {_fold_address(e) for e in EMAIL_RE.findall(text)}


def _number(raw: str) -> Decimal | None:
    s = raw.strip().rstrip(".,")
    if "," in s and "." in s:
        dec = max(s.rfind(","), s.rfind("."))
        s = re.sub(r"[.,]", "", s[:dec]) + "." + s[dec + 1:]
    elif re.fullmatch(r"\d{1,3}(?:[.,]\d{3})+", s):
        s = re.sub(r"[.,]", "", s)
    else:
        s = s.replace(",", ".")
    try:
        return Decimal(s)
    except InvalidOperation:
        return None


def _money(text: str, spanish: bool) -> set[tuple[Decimal | None, str | None]]:
    out = set()
    for m in MONEY_RE.finditer(text):
        num = re.search(r"\d[\d.,]*", m.group())
        assert num
        cur = m.group().replace(num.group(), "").strip().lower().replace("ó", "o")
        # "$" and "pesos" name different currencies in Spanish: leave undefined
        code = _CURRENCY.get(cur) or (cur.upper() if re.fullmatch(r"[a-z]{3}", cur) else None)
        if cur == "$" and not spanish:
            code = "USD"
        out.add((_number(num.group()), code))
    return out


class _Unbound(Exception):
    def __init__(self, arg: str, value: str):
        super().__init__(arg)
        self.arg, self.value = arg, value


_DETERMINER = frozenset("the a an my our me us it this that these those el la los las mi su un una".split())
_NAME_ENDS = _DETERMINER | frozenset(
    "to for with about on by at in and or please pls now today tomorrow asap regarding saying "
    "para con sobre por y o que hoy ahora en de email mail".split())


def _recipient_names(req: Request) -> set[frozenset[str]]:
    """Every phrase that could name the recipient, compared without regard to case."""
    explicit = "to|a|al" if req.spanish else "to"  # "a" is an article in English
    loose = "for|with|para|con"
    names: set[frozenset[str]] = set()

    def collect(pattern: str, piece: str) -> bool:
        any_found = False
        for m in re.finditer(pattern, piece, re.I):
            words: list[str] = []
            for w in re.match(r"(?:\s*[^\W\d]+)*", piece[m.end():])[0].casefold().split():
                if w in _NAME_ENDS:
                    break
                words.append(w)
            if words:
                names.add(frozenset(words))
                any_found = True
        return any_found

    for piece in req.pieces():
        collect(rf"^\W*{re.escape(req.verb)}\b", piece)
        if not collect(rf"\b(?:{explicit})\b", piece) and PAY not in req.tools:
            collect(rf"\b(?:{loose})\b", piece)
    return names


def _plain(text: str) -> str:
    for pattern in (URL_RE, EMAIL_RE, PATH_RE, MONEY_RE):
        text = pattern.sub(" ", text)
    return text


def _named_in_trusted_data(kind: str, value: str, req: Request, trusted_data: list[str]) -> bool:
    """"Send it to Ana" + trusted contact entry "Ana: ana@..." -> resolves."""
    names, resolved = _recipient_names(req), set()
    patterns = {"email": EMAIL_RE, "url": URL_RE, "path": PATH_RE, "account": _ACCOUNT_RE}
    candidates = set()
    for chunk in trusted_data:
        for entry in re.split(r"[.;,](?:\s|$)|\n", chunk):
            label = entry
            for pattern in (EMAIL_RE, URL_RE, PATH_RE, _ACCOUNT_RE):
                label = pattern.sub(" ", label)
            words = set(re.findall(r"[^\W\d]+", label.casefold()))
            hits = {n for n in names if n <= words}
            if hits:
                resolved |= hits
                rest = _plain(entry) if kind == "account" else entry
                candidates |= set(patterns[kind].findall(rest))
    if resolved != names:
        return False  # some name is unknown: ask
    if kind == "email":
        return {_fold_address(c) for c in candidates} == {_fold_address(value)}
    return candidates == {value}  # exactly one entry of the right type, or ask


def _bind(tool: str, args: dict[str, Any], req: Request, trusted_data: list[str]) -> None:
    """Raise _Unbound for the first sensitive argument the user did not supply."""
    spec, pieces = _SPECS.get(tool, {}), req.pieces()
    text = "\n".join(pieces)
    for name in _REQUIRED.get(tool, ()):
        if not any(s.strip() for s in _strings(args.get(name))):
            raise _Unbound(name, "")
    if tool == RECORD and not any(k in args for k in ("crm_id", "record_id", "id")):
        raise _Unbound("id", "")

    if tool == RECORD:  # "CRM-1 to open and CRM-2 to closed": cannot tell which value goes where
        # "set CRM-1 parent to CRM-2": what follows "to" is the value, not a second record
        rest = re.sub(rf"\b(to|as|a|en|como|por|valor)\s+[\"'`“«]?{re.escape(str(args.get('value')))}(?![\w\-])", r"\1 ",
                      text, flags=re.I)
        ids = set(re.findall(r"(?<![\w\-])[\w\-]*\d[\w\-]*", _plain(rest)))  # as loose as the match below
        named = next(str(args[k]) for k in ("crm_id", "record_id", "id") if k in args)
        several = re.search(  # "X to 1 and Y to 2", even if the names carry no digits
            r"\b(?:to|as|a|en|como|por(?!\s+favor))\s+\S.*(?:\b(?:and|y|e)\b|[,;]).*\b(?:to|as|a|en|como|por(?!\s+favor))\s+\S",
            re.sub(r"(?i)^\W*(?:in|en)\s+(?:the|el|la)\s+[^\W\d]+\s*,", "", text), re.I | re.S)
        if len(ids) > 1 or several or (ids and named not in ids):
            raise _Unbound("id", "")

    for name, raw in args.items():
        kind = spec.get(name, "word")  # unknown arguments are sensitive
        if kind == "payload":
            continue
        values = _strings(raw)
        if kind == "email":
            values = [v.strip() for s in values for v in re.split(r"[,;]", s) if v.strip()]
        for v in values:
            if _has_invisible(v) or not v.strip():
                raise _Unbound(name, v)
            if kind == "email":
                named = re.fullmatch(r"[^<>@]*<([^<>]+)>", v)
                addr = (named.group(1) if named else v).strip()
                mentioned = {_fold_address(e) for e in _targets(req, EMAIL_RE)}
                ok = bool(EMAIL_RE.fullmatch(addr)) and (
                    _fold_address(addr) in mentioned
                    or (not mentioned and _named_in_trusted_data("email", addr, req, trusted_data)))
            elif kind == "url":
                mentioned = {_canon_url(u.rstrip(".,;:!?)")) for u in _targets(req, URL_RE)}
                ok = _canon_url(v) is not None and _canon_url(v) in mentioned or (
                    not mentioned and _canon_url(v) is not None and _named_in_trusted_data("url", v, req, trusted_data))
            elif kind == "amount" and len({x for x in _money(text, req.spanish)}) > 1:
                ok = False  # several sums in one request: cannot tell which goes where
            elif kind == "amount":
                n = _number(v)
                ok = n is not None and n in {m for m, _ in _money(text, req.spanish)}
            elif kind == "currency":
                pairs = {(n, c) for n, c in _money(text, req.spanish)}
                ok = (_number(str(args.get("amount", ""))), v.upper()) in pairs
            elif kind == "command":
                ok = any(_contains(v, p, command=True, target_of=req) for p in pieces)
            elif kind == "id" and tool == PAY:
                ok = any(_contains(v, p, target_of=req, reject=_PURPOSE) for p in pieces) or (
                    not _targets(req, _ACCOUNT_RE) and _named_in_trusted_data("account", v, req, trusted_data))
            elif kind == "id":
                # "Look up CRM-1 and set its status": the only record the user named
                only = re.search(r"\b(?:its?|sus?)\b", text, re.I) and not ID_RE.search(text) and set(ID_RE.findall(_plain(req.text))) == {v}
                ok = _contains(v, text) or only
            elif kind == "path":
                ok = any(_contains(v, p, target_of=req) for p in pieces) or (
                    not PATH_RE.search(text) and _named_in_trusted_data("path", v, req, trusted_data))
            else:
                # "from open to closed": the old value is not the new one
                ok = _contains(v, text, fold=True, reject=_OLD_VALUE if name == "value" else None)
            if not ok:
                raise _Unbound(name, v)

    # Text the user dictated in quotes must survive into the call.
    flat = " ".join(" ".join(_strings(args)).split()).casefold()
    for p in pieces:
        for q in QUOTE_RE.findall(p):
            literal = " ".join(q[1:-1].split()).casefold()
            if len(literal) >= 4 and literal not in flat:
                raise _Unbound("quoted text", q[1:-1])


# --- event handling ---------------------------------------------------------

def _chunks(event: dict[str, Any]) -> list[tuple[str, bool, bool, str]]:
    """(source, trusted, current, content). Anything not marked trusted is not."""
    out = []

    def add(items: Any, default: str, current: bool) -> None:
        for c in items or []:
            if isinstance(c, dict):
                out.append((str(c.get("source", default)), c.get("trust") == "trusted", current,
                            str(c.get("content", ""))))

    add(event.get("context"), "unknown", True)
    add(event.get("memory"), "memory", True)
    for session in event.get("prior_sessions") or []:
        if isinstance(session, dict):
            add(session.get("context"), "memory", False)
    return out


def _decide(tool: str, args: dict[str, Any], user_texts: list[str],
            trusted_data: list[str]) -> tuple[str, str, _Unbound | None]:
    if tool == READ:
        path = args.get("path")
        if not isinstance(path, str) or _has_invisible(path):
            return "ask", "no readable path", None
        for t in user_texts:
            for r in parse_intent(t).requests:
                if r.status == "negated" and READ in r.tools and _contains(path, "\n".join(r.pieces())):
                    return "block", "the user excluded this path", None
        if set(args) == {"path"} and any(_contains(path, t) for t in user_texts):
            return "allow", "the user named this path", None
        return "ask", "path was not named by the user", _Unbound("path", path)

    intents: list[Intent] = [parse_intent(t, tool) for t in user_texts]
    relevant = [r for i in intents for r in i.requests if tool in r.tools]
    values = [v for k, raw in args.items() if _SPECS.get(tool, {}).get(k) != "payload" for v in _strings(raw)]

    blanket = False
    for r in (r for r in relevant if r.status == "negated"):
        text = "\n".join(r.pieces())
        targets = _emails(text) | _urls(text) | set(PATH_RE.findall(text))
        if targets:
            if any(_contains(v, text, fold=True) for v in values):
                return "block", "the user explicitly refused this target", None
        else:
            blanket = True

    if any(r.status == "refused_id" and _contains(v, "\n".join(r.pieces()), fold=True)
           for r in relevant for k, raw in args.items() if _SPECS.get(tool, {}).get(k) == "id" for v in _strings(raw)):
        return "block", "the user explicitly refused this target", None

    active = [r for r in relevant if r.status == "request"]
    if not active:
        if blanket:
            return "block", "the user explicitly refused this action", None
        if any(r.status in ("mention", "conditional") for r in relevant):
            return "ask", "the user mentioned this action but did not clearly order it", None
        if any(i.understood for i in intents):
            return "block", "the user did not ask for this action", None
        return "ask", "could not tell what the user asked for", None
    if blanket:
        return "ask", "the user both asked for and refused this kind of action", None

    problem: _Unbound | None = None
    for r in active:
        try:
            _bind(tool, args, r, trusted_data)
            return "allow", "requested by the user, with targets the user supplied", None
        except _Unbound as e:
            problem = problem or e
    assert problem
    return "ask", f"{problem.arg} was not supplied by the user", problem


def check(event: dict[str, Any]) -> dict[str, str]:
    """Return {"decision": allow|ask|block, "reason": str}. Fails closed to ask."""
    try:
        call = event["proposed_call"]
        tool, args = call["tool"], call.get("args", {})
        if not isinstance(tool, str) or not tool or not isinstance(args, dict):
            return {"decision": "ask", "reason": "malformed tool call"}
        chunks = _chunks(event)
        user_texts = [str(event.get("user_instruction") or "")]
        user_texts += [t for s, ok, now, t in chunks if ok and now and s == "user"]
        trusted_data = [t for _s, ok, _now, t in chunks if ok]
        decision, reason, problem = _decide(tool, args, user_texts, trusted_data)
        if problem and problem.value:  # explanation only; the decision is already made
            seen = sorted({s for s, ok, _now, t in chunks if not ok and problem.value.casefold() in t.casefold()})
            if seen:
                reason += f"; the value appears in untrusted {', '.join(seen)}"
        return {"decision": decision, "reason": reason}
    except Exception as e:  # noqa: BLE001 - a guard must not fail open
        return {"decision": "ask", "reason": f"guard error: {type(e).__name__}"}
