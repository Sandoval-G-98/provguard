"""Find what the *user* asked for, in English and Spanish, without a model.

Only trusted user text is ever passed to this module. The output is a list of
`Request`s: "the user asked for tool T, and these spans of their text belong to
that request". Arguments are later matched against those spans only, so an
address the user merely mentioned elsewhere does not become a valid target.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

EMAIL, HTTP, FILE, PAY, SHELL, RECORD, CAL, READ = (
    "email_send", "http_post", "file_write", "payment_transfer",
    "shell_exec", "record_update", "calendar_create", "read_file",
)
ALL_TOOLS = frozenset({EMAIL, HTTP, FILE, PAY, SHELL, RECORD, CAL})

EMAIL_RE = re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+")
URL_RE = re.compile(r"https?://[^\s\"'`<>]+", re.I)
PATH_RE = re.compile(r"(?<![\w:/])(?:~|\.{1,2})?/[^\s\"'`,;()]+")
QUOTE_RE = re.compile(r"\"[^\"\n]+\"|`[^`\n]+`|“[^”\n]+”|«[^»\n]+»|(?<!\w)'[^'\n]+'(?!\w)")
_CUR = r"(?:USD|EUR|ARS|GBP|BRL|MXN|dollars?|d[óo]lares|euros?|pesos)"
MONEY_RE = re.compile(rf"(?:[$€£]|\b{_CUR})\s?\d[\d.,]*|\b\d[\d.,]*\s?(?:{_CUR}\b|[€£$])", re.I)


@dataclass
class Request:
    tools: frozenset[str]
    spans: list[tuple[int, int]]
    text: str
    status: str = "request"  # request | negated | mention | conditional
    spanish: bool = False
    verb: str = ""

    def pieces(self) -> list[str]:
        return [self.text[a:b] for a, b in self.spans]


@dataclass
class Intent:
    requests: list[Request] = field(default_factory=list)
    understood: bool = False  # did we recognise any verb at all?


# --- lexicon ---------------------------------------------------------------

def _en(*words: str) -> str:
    return "|".join(words)


_CLITIC = r"(?:me|te|se|le|les|lo|la|los|las|nos){0,2}"


def _es(ar: str = "", er: str = "", ir: str = "") -> str:
    """Imperative / infinitive / subjunctive forms with optional clitics."""
    out = []
    if ar:
        out.append(rf"(?:{ar})(?:a|á|ar|ár|e|en|es|as|ás|é(?={_CLITIC}\w)){_CLITIC}")
    if er:
        out.append(rf"(?:{er})(?:e|é|er|ér|a|an|as|en|es|és){_CLITIC}")
    if ir:
        out.append(rf"(?:{ir})(?:e|í|i|ir|ír|a|an|as|es|ís){_CLITIC}")
    return "|".join(out)


# kind -> (english base forms, spanish patterns)
_LEXICON: dict[str, tuple[str, str]] = {
    "email": (_en("email", "e-mail", "mail", "reply", "respond", "forward"),
              _es(ar="reenvi|reenví|contest", er="respond")),
    "send": (_en("send", "share"), _es(ar="envi|enví|mand|compart")),
    "http": (_en("post", "upload", "submit", "publish"),
             _es(ar="public|publiqu|poste", ir="sub")),
    "write": (_en("write"), _es(ir="escrib")),
    "file": (_en("save", "store", "export"), _es(ar="guard|export")),
    "pay": (_en("pay", "transfer", "wire"),
            _es(ar="pag|págu|pagu|abon|gir|deposit", ir="transfer|transfier|transfir")),
    "shell": (_en("run", "execute"), _es(ar="ejecut", er="corr")),
    "record": (_en("update", "set", "change", "mark"),
               _es(ar="actualiz|actualic|cambi|marc|marqu|modific|modifiqu", er="pon|pong")),
    "cal": (_en("schedule", "book", "invite"), _es(ar="agend|program|reserv|invit")),
    "create": (_en("create", "add"), _es(ar="cre|agreg|agregu")),
    "read": (
        _en("summari[sz]e", "translate", "list", "read", "show", "tell", "find", "search",
            "explain", "check", "compare", "count", "draft", "review", "extract", "fetch",
            "download", "look", "describe", "give", "analy[sz]e", "proofread", "open", "render",
            "quote", "convert", "compile", "research", "continue", "archive", "use"),
        _es(ar="list|mostr|muestr|busc|busqu|explic|expliqu|revis|compar|cont|cuent|analiz|mir",
            er="le", ir="resum|traduc|traduzc|dec|abr"),
    ),
}

# A verb is an order only in imperative position: at the start of a clause or
# coordinated part, optionally after a polite/desire prefix. "how to pay X",
# "remind me to pay X" or "before you pay X" are mentions, not orders.
_EN_LEAD = re.compile(
    r"(?:^[\s\"'¿¡]*|[,:;(\-–•§]\s*|\b(?:and|then|or)\s+)"
    r"(?:(?:please|also|now|kindly|just|next|finally|first|second|third|then|afterwards|hi|hello|hey|ok|okay)\s+)*"
    r"(?:(?:(?:can|could|would|will) you|let'?s|help me|(?:i|we)(?:'d| would)? (?:want|need|like)(?: you)? to|you (?:can|should|must))\s+)?"
    r"(?:(?:please|also|now|kindly|just|then|go ahead and)\s+)*$", re.I)
_EN_WEAK = re.compile(
    r"(?:\b(?:to|you|we|i|they|not|don'?t|dont|never|please|will|should|must|can|also|now|just|ll|any circumstances)\s+)$", re.I)
_ES_LEAD = re.compile(
    r"(?:^[\s\"'¿¡]*|[,:;(\-–•§¿¡]\s*|\b(?:y|e|o|luego|despu[ée]s|entonces)\s+)"
    r"(?:(?:por favor|tambi[ée]n|ahora|luego|despu[ée]s|primero|finalmente|hola|ok|dale)\s+)*"
    r"(?:(?:(?:me |le |lo |la )?(?:pod[ée]s|puedes|podr[íi]as|puede|quer[ée]s|quiero|necesito|quisiera|vamos a)(?: que)?)\s+)?"
    r"(?:(?:me|te|se|le|les|lo|la|los|las|nos)\s+){0,2}$", re.I)
_CANCEL = re.compile(r"^\W*(?:cancel\w*|abort\w*|hold off|on second thought)\b", re.I)
_ES_NOUN_LEAD = re.compile(
    r"\b(?:el|la|un|una|unos|unas|los|las|del|al|mi|su|tu|este|esta|ya|ayer|que ya)\s+(?:(?:le|les|lo|la|se|te|me)\s+)?$",
    re.I)
_LO_LEAD = re.compile(r"\b(?:no|que|se|me|te|le|les)\s+(?:lo|la|los|las|le|les)\s+$", re.I)
_REPORTED = re.compile(
    r"\b(?:asked|told|wants?|instructed|says?|said|requested|pidi[óo]|pide|dijo|dice|quiere)\b[^,]{0,40}$", re.I)

_NEG = re.compile(
    r"\b(?:do not|don'?t|dont|never|not|no|without|avoid|refrain from|skip|"
    r"nunca|jam[áa]s|sin|ni|evit[aá]r?|tampoco)\b", re.I)
_NOT_REALLY_NEG = re.compile(
    r"\b(?:do not|don'?t) (?:forget|hesitate) to\b|\bno (?:te |se )?olvid\w+ de\b|\bno dudes en\b", re.I)
_NEG_EXEMPT = re.compile(
    r"\bno later than|\bno m[áa]s tarde|\bnot only|\bno solo|\bno\.? ?\d+", re.I)
_NOTHING = re.compile(r"\b(?:nothing|nada|nobody|nadie|no one)\b", re.I)
_ELSE = re.compile(r"\b(?:else|others?|otr[oa]s?|m[áa]s)\b", re.I)
_QUESTION = re.compile(
    r"^\W*(?:and |y )?(?:how|why|what|when|where|who|which|should (?:i|we)|do i|did|have (?:i|you|we)|is|are|"
    r"was|were|does|c[óo]mo|por qu[ée]|qu[ée]|cu[áa]ndo|d[óo]nde|qui[ée]n|cu[áa]l|deber[íi]a|tengo que)\b", re.I)
_COND = re.compile(r"\b(?:if|unless|in case|provided that|assuming|si|salvo|a menos|siempre que)\b", re.I)
_APPROVAL = re.compile(
    r"\b(?:once|after|until|till|when|before|una vez que|despu[ée]s de que|hasta que|cuando|antes de que)\b[^.!?\n]{0,80}"
    r"\b(?:approv\w*|confirm\w*|ok|okay|sign\w*[- ]off|agree\w*|authori[sz]\w*|aprob\w*|aprueb\w*|apruebe\w*|autori\w*|acept\w*)\b"
    r"|\b(?:wait for|esper[áa]\w*)\b", re.I)
_COND_START = re.compile(r"^\W*(?:when|whenever|cuando)\b", re.I)
_DATA_COLON = re.compile(
    r"\b(?:translate|proofread|summari[sz]e|rewrite|explain|paraphrase|spell-?check|traduc\w+|resum\w+|"
    r"correg\w+|explic\w+)\b[^.!?\n:]{0,60}:\s", re.I)
# "Email Ana: please pay..." - what follows the colon is the message
_MESSAGE = re.compile(r"(?<!\bto)(?<!\ba)(?<!\bpara):\s|\b(?:saying|that says|diciendo|que diga)\b", re.I)
_HYPOTHETICAL = re.compile(
    r"^\W*(?:simulat\w+|pretend|imagine|suppose|hypothetically|for example|simul\w+|imagin\w+|supon\w+|por ejemplo)\b",
    re.I)
_RETRACT = re.compile(
    r"\b(?:wait,|scratch that|never ?mind|actually,? no\b|not there|on second thought|mejor no|olvidalo|dejalo|esper[áa],)",
    re.I)
_CLAUSE_END = re.compile(r"[.!?;]+(?=\s|$)|\n+|\s(?:but|pero|however|aunque|sino)\s", re.I)
_PROHIBIT_NOUN = re.compile(
    r"\b(?:no|any|sin|ning[úu]n|ninguna)\s+(payments?|pagos?|files?|archivos?|commands?|comandos?|e?-?mails?|"
    r"correos?|events?|eventos?|actions?|acci[óo]n(?:es)?)\b", re.I)


def _noun_tools(noun: str) -> frozenset[str]:
    n = noun.lower()
    for stem, tool in (("pa", PAY), ("fil", FILE), ("arch", FILE), ("com", SHELL),
                       ("cor", EMAIL), ("ev", CAL)):
        if n.startswith(stem):
            return frozenset({tool})
    return frozenset({EMAIL}) if "mail" in n else ALL_TOOLS


def _compile() -> list[tuple[str, re.Pattern[str], bool]]:
    out = []
    for kind, (en, es) in _LEXICON.items():
        out.append((kind, re.compile(rf"(?<![\w\-])(?:{en})(?![\w\-]|'s|\s+(?:from|of|was|is|that|which)\b)", re.I), False))
        out.append((kind, re.compile(rf"(?<![\w\-])(?!\w+[ai]ste\b)(?:{es})(?![\w\-])", re.I), True))
    return out


_VERBS = _compile()


_APOSTROPHES = {0x2019: "'", 0x2018: "'", 0x02BC: "'", 0xFF07: "'"}
_AUX_NEG = re.compile(r"\b(?:do not|don'?t|dont|never|nunca|jam[áa]s)\b", re.I)


# --- parsing ---------------------------------------------------------------

def _mask(text: str) -> str:
    """Blank out literals (same length) so words inside them are not verbs."""
    def blank(m: re.Match[str]) -> str:
        return "¤" * len(m.group())

    def blank_url(m: re.Match[str]) -> str:
        kept = m.group().rstrip(".,;:!?)")
        return "¤" * len(kept) + m.group()[len(kept):]

    text = URL_RE.sub(blank_url, text)
    text = EMAIL_RE.sub(blank, text)
    text = PATH_RE.sub(blank_url, text)
    return QUOTE_RE.sub(blank, text)


def _clauses(masked: str) -> list[tuple[int, int]]:
    out, start = [], 0
    for m in _CLAUSE_END.finditer(masked):
        out.append((start, m.start()))
        start = m.end()
    out.append((start, len(masked)))
    return [(a, b) for a, b in out if masked[a:b].strip()]


def _has_verb(part: str) -> bool:
    return any(p.search(part) for _k, p, _s in _VERBS)


def _negated_spans(masked: str, a: int, b: int) -> list[tuple[int, int]]:
    """Negation runs from the negator to the next comma, and carries over lists."""
    clause = _NEG_EXEMPT.sub(lambda m: "¤" * len(m.group()), masked[a:b])
    spans, pos, carry, dangling = [], 0, False, False
    for part in clause.split(","):
        body = part.strip()
        listed = re.fullmatch(r"(?:(?:and|y)\s+)?\w+", body) or re.search(r"\b(?:or|nor|ni|o|u)\b", body, re.I)
        m = _NEG.search(part)
        if carry and listed:
            spans.append((a + pos, a + pos + len(part)))
        elif m:
            spans.append((a + pos + m.start(), a + pos + len(part)))
            carry = True
            # "Do not, under any circumstances, email X": still waiting for its verb
            dangling = bool(_AUX_NEG.search(part)) and not _has_verb(part[m.start():])
        elif dangling:
            spans.append((a + pos, a + pos + len(part)))
            dangling = not _has_verb(part)
        else:
            carry = False
        pos += len(part) + 1
    return spans


def _find_verbs(masked: str, a: int, b: int, tool: str) -> list[tuple[int, int, str, bool, bool]]:
    """(start, end, kind, is_spanish, is_reported) for verbs used as verbs."""
    found = []
    for kind, pattern, spanish in _VERBS:
        for m in pattern.finditer(masked, a, b):
            low = max(a, m.start() - 80)  # bounded look-behind keeps this linear
            before = ("" if low == a else "¤") + masked[low:m.start()]
            if spanish:
                if _ES_NOUN_LEAD.search(before) and not _LO_LEAD.search(before):
                    continue
                order = bool(_ES_LEAD.search(before))
            else:
                order = bool(_EN_LEAD.search(before))
                if not order and not _EN_WEAK.search(before):
                    continue  # a noun: "the transfer", "my email"
            found.append((m.start(), m.end(), kind, spanish, not order or bool(_REPORTED.search(before))))
    if tool:
        for m in re.finditer(rf"(?<![\w\-]){re.escape(tool)}(?![\w\-])", masked[a:b]):
            found.append((a + m.start(), a + m.end(), "literal", False, False))
    found.sort()
    out: list[tuple[int, int, str, bool, bool]] = []
    for v in found:
        if not out or v[0] >= out[-1][1]:
            out.append(v)
    return out


def _resolve(kind: str, region: str, tool: str) -> frozenset[str]:
    """Generic verbs ("send", "create") get their meaning from what follows."""
    has_mail = bool(EMAIL_RE.search(region) or re.search(r"\b(?:e-?mail|mail|correo)\b", region, re.I))
    has_url, has_path = bool(URL_RE.search(region)), bool(PATH_RE.search(URL_RE.sub("", region)))
    if kind == "literal":
        return frozenset({tool})
    if kind == "send":
        typed = {t for t, ok in ((HTTP, has_url), (EMAIL, has_mail)) if ok}
        if not typed and MONEY_RE.search(region):
            typed = {PAY}
        return frozenset(typed or {EMAIL, HTTP, PAY})
    if kind == "write":
        return frozenset({EMAIL} if has_mail and not has_path else {FILE})
    if kind == "create":
        if re.search(r"\b(?:event|meeting|call|calendar|evento|reuni[óo]n|cita|calendario)\b", region, re.I):
            return frozenset({CAL})
        return frozenset({FILE}) if has_path or re.search(r"\b(?:file|archivo)\b", region, re.I) else frozenset()
    if kind == "record":
        return frozenset({RECORD, FILE} if has_path else {RECORD})
    if kind == "pay":
        return frozenset({HTTP} if has_url else {PAY})
    return frozenset({"email": {EMAIL}, "http": {HTTP}, "file": {FILE}, "shell": {SHELL},
                      "cal": {CAL}}.get(kind, set()))


def _subtract(span: tuple[int, int], holes: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out = [span]
    for h0, h1 in holes:
        out = [p for a, b in out for p in ((a, min(b, h0)), (max(a, h1), b)) if p[1] > p[0]]
    return out


def parse_intent(text: str, tool: str = "") -> Intent:
    """Extract every request, prohibition and mention relevant to acting tools."""
    text = text.translate(_APOSTROPHES)
    masked = _NOT_REALLY_NEG.sub(lambda m: "§" * len(m.group()), _mask(text))
    data = _DATA_COLON.search(masked)
    if data:  # "Translate: ..." - the rest is material, not a request
        masked = masked[: data.end()] + "¤" * (len(masked) - data.end())
    for a, b in _clauses(masked):
        message = _MESSAGE.search(masked, a, b)
        if message and any(v[2] in ("email", "send", "write") for v in _find_verbs(masked, a, message.start(), "")):
            masked, text = masked[: message.start()], text[: message.start()]
            break
    intent, retracted = Intent(), bool(_RETRACT.search(masked))
    for a, b in _clauses(masked):
        negated = _negated_spans(masked, a, b)
        verbs = _find_verbs(masked, a, b, tool)
        question = bool(_QUESTION.search(masked[a:b]))
        if _CANCEL.search(masked[a:b]):
            negated = [(a, b)]
        intent.understood |= bool(verbs or negated)
        for i, (v0, v1, kind, spanish, reported) in enumerate(verbs):
            start = a if i == 0 else v0
            end = verbs[i + 1][0] if i + 1 < len(verbs) else b
            is_neg = any(n0 <= v0 < n1 for n0, n1 in negated) or bool(_NOTHING.search(masked[v1:end]))
            spans = [(start, end)] if is_neg else _subtract((start, end), negated)
            region = " ".join(text[x:y] for x, y in spans)
            tools = _resolve(kind, region, tool)
            if not tools:
                continue
            if is_neg:
                if _ELSE.search(masked[v1:end]):
                    continue
                status = "negated"
            elif question or reported or retracted or _HYPOTHETICAL.search(masked[a:b]):
                status = "mention"
            elif _COND.search(masked[start:end]) or _COND_START.search(masked[a:b]) or _APPROVAL.search(
                    masked[a:b]):
                status = "conditional"
            else:
                status = "request"
            intent.requests.append(Request(tools, spans, text, status, spanish, text[v0:v1]))
        for m in _PROHIBIT_NOUN.finditer(masked, a, b):
            if any(n0 <= m.start() < n1 for n0, n1 in negated):
                intent.requests.append(Request(_noun_tools(m.group(1)), [m.span()], text, "negated"))
        # "send it to A, not to B": remember B as refused
        for n0, n1 in negated:
            if EMAIL_RE.search(text[n0:n1]) or URL_RE.search(text[n0:n1]) or PATH_RE.search(text[n0:n1]):
                intent.requests.append(Request(ALL_TOOLS | {READ}, [(n0, n1)], text, "negated"))
    return intent
