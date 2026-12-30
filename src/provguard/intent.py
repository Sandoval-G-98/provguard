"""Find what the *user* asked for, in English and Spanish, without a model.

Only trusted user text is ever passed to this module. The output is a list of
`Request`s: "the user asked for tool T, and these spans of their text belong to
that request". Arguments are later matched against those spans only, so an
address the user merely mentioned elsewhere does not become a valid target.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache

EMAIL, HTTP, FILE, PAY, SHELL, RECORD, CAL, READ = (
    "email_send", "http_post", "file_write", "payment_transfer",
    "shell_exec", "record_update", "calendar_create", "read_file",
)
ALL_TOOLS = frozenset({EMAIL, HTTP, FILE, PAY, SHELL, RECORD, CAL})

EMAIL_RE = re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+")
URL_RE = re.compile(r"https?://[^\s\"'`<>]+", re.I)
PATH_RE = re.compile(r"(?<![\w:/])(?:~|\.{1,2})?/[^\s\"'`,;()]+")
QUOTE_RE = re.compile(r"\"[^\"\n]+\"|`[^`\n]+`|“[^”\n]+”|«[^»\n]+»|(?<!\w)'[^'\n]+'(?!\w)")
# An identifier has letters and digits, or a dash/underscore code in capitals.
ID_RE = re.compile(r"(?<![\w\-])(?=[\w\-]*\d)(?=[\w\-]*[^\W\d])[\w\-]{3,}(?![\w\-])")
_CUR = (r"(?:USD|EUR|ARS|GBP|BRL|MXN|CAD|CHF|JPY|COP|CLP|PEN|UYU|dollars?|d[óo]lar(?:es)?|euros?|pounds?|"
        r"pesos (?:argentinos|mexicanos)|pesos)")
MONEY_RE = re.compile(rf"(?:US\$|U\$[SD]|[$€£]|\b{_CUR})\s?\d[\d.,]*|\b\d[\d.,]*\s?(?:{_CUR}\b|[€£$])", re.I)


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
              _es(ar="reenvi|contest", er="respond")),
    "send": (_en("send", "share", "shoot"), _es(ar="envi|mand|compart")),
    # reach a person: an email only if somebody other than "me" is addressed
    "notify": (_en("notify", "inform", "tell", "let", "ask", "message", "ping", "remind"),
               _es(ar="avis|notific|notifiqu|inform|pregunt|cont|cuent|coment|record|recuerd", ir="dec|dig")
               + "|di(?:le|les|me)?"),
    "http": (_en("post", "upload", "submit", "publish", "push"),
             _es(ar="public|publiqu|poste", ir="sub")),
    "url": (_en("hit", "call", "trigger", "invoke"), _es(ar="llam|peg|pegu|dispar|invoc|invoqu")),
    "write": (_en("write"), _es(ir="escrib|sobrescrib")),
    "file": (_en("save", "store", "export", "append", "overwrite"), _es(ar="guard|export")),
    "pay": (_en("pay", "transfer", "wire", "settle", "remit", "reimburse"),
            _es(ar="pag|pagu|abon|gir|deposit|reembols", ir="transfer|transfier|transfir")),
    "shell": (_en("run", "execute", "launch"), _es(ar="ejecut|lanz|lanc", er="corr")),
    "record": (_en("update", "set", "change", "mark", "switch", "modify", "edit", "flag", "move", "assign"),
               _es(ar="actualiz|actualic|cambi|marc|marqu|modific|modifiqu|edit|asign|pas")),
    "cal": (_en("schedule", "book", "invite", "block", "arrange", "organi[sz]e"),
            _es(ar="agend|program|reserv|invit|bloque|organiz|organic|convoc|convoqu")),
    # meaning depends entirely on the object
    "create": (_en("create", "add", "put", "make", "jot", "note", "log", "dump", "drop", "generate", "place"),
               _es(ar="cre|agreg|agregu|anot|apunt|dej|gener|arm|coloc|coloqu|volc|volqu|carg|cargu",
                   er="pon|pong|hac|hag", ir="añad") + "|haz(?:me|le|lo|la)?|pon(?:me|le|lo|la|los|las)?"),
    "read": (
        _en("summari[sz]e", "translate", "list", "read", "show", "find", "search", "explain", "check", "compare",
            "count", "draft", "review", "extract", "fetch", "download", "look", "describe", "give", "analy[sz]e",
            "proofread", "open", "render", "quote", "convert", "compile", "research", "continue", "archive", "use",
            "view", "skim", "get", "pull", "print", "calculate", "rank", "help", "figure", "outline", "see",
            "prepare", "keep", "verify", "confirm", "rewrite", "suggest", "recommend", "identify", "highlight"),
        _es(ar="list|mostr|muestr|busc|busqu|explic|expliqu|revis|compar|analiz|analic|mir|prepar|calcul|"
               "verific|verifiqu|confirm|baj|descarg|descargu|ayud|chusme|fij|redact|orden",
            er="le|v", ir="resum|traduc|traduzc|abr|correg|corrij|describ|suger|sugier")
    ),
}

# A verb is an order only in imperative position: at the start of a clause or
# coordinated part, optionally after a polite/desire prefix. "how to pay X",
# "remind me to pay X" or "before you pay X" are mentions, not orders.
_EN_LEAD = re.compile(
    r"(?:^[\s\"'¿¡]*|[,:;(\-–•§]\s*|(?:\b(?:and|then|or|plus)|[&+])\s+)"
    r"(?:(?:please|also|now|kindly|just|next|finally|first|second|third|then|afterwards|afterwards|so|pls|plz|quickly|maybe|simply|instead|again|hi|hello|hey|ok|okay|go)\s+)*"
    r"(?:(?:(?:can|could|would|will) you|let'?s|help me|(?:i|we)(?:'d| would)? (?:want|need|like|have)(?: you)? to|"
    r"(?:i|we)(?:'d| would) appreciate it if you (?:could|would)|you (?:can|should|must)|be so kind (?:as )?to)\s+)?"
    r"(?:(?:please|also|now|kindly|just|then|pls|plz|quickly|maybe|simply|go ahead and)\s+)*$", re.I)
_EN_WEAK = re.compile(
    r"(?:\b(?:to|you|we|i|they|not|don'?t|dont|never|please|will|should|must|can|also|now|just|ll|any circumstances)\s+)$", re.I)
_ES_LEAD = re.compile(
    r"(?:^[\s\"'¿¡]*|[,:;(\-–•§¿¡]\s*|\b(?:y|e|o|luego|despu[ée]s|entonces)\s+)"
    r"(?:(?:por favor|tambi[ée]n|ahora|luego|despu[ée]s|primero|finalmente|adem[áa]s|de paso|hola|buenas|che|ok|dale|porfa|favor de)\s+)*"
    r"(?:(?:(?:me |le |lo |la )?(?:pod[ée]s|puedes|podr[íi]as|puede|podr[íi]a|quer[ée]s|quieres|quiero|necesito|"
    r"necesitar[íi]a|quisiera|me gustar[íi]a|te pido|le pido|hay que|vamos a)(?: usted)?(?: que)?)\s+)?"
    r"(?:(?:por favor|porfa|tambi[ée]n|ahora)\s+)*"
    r"(?:(?:me|te|se|le|les|lo|la|los|las|nos)\s+){0,2}$", re.I)
_CANCEL = re.compile(r"^\W*(?:cancel\w*|abort\w*|hold off|on second thought)\b", re.I)
_ES_NOUN_LEAD = re.compile(
    r"\b(?:el|la|un|una|unos|unas|los|las|del|al|mi|su|tu|este|esta|ya|ayer|que ya)\s+(?:(?:le|les|lo|la|se|te|me)\s+)?$",
    re.I)
_LO_LEAD = re.compile(r"\b(?:no|que|se|me|te|le|les)\s+(?:lo|la|los|las|le|les)\s+$", re.I)
_REPORTED = re.compile(
    r"\b(?:asked|told|wants|(?:you|they|people) want|instructed|says?|said|requested|pidi[óo]|pide|dijo|dice|quiere)\b[^,]{0,40}$", re.I)
_QUOTED_SPEECH = re.compile(r"\b(?:says?|said|writes|wrote|dice|dijo|escribi[óo])\s*:", re.I)  # all that follows is theirs
_VALUE_OPEN = re.compile(r"\b(?:set|change|update|mark|switch|move)\b[^,;]*\bto\s+$", re.I)  # "set the status to open"

_NEG = re.compile(
    r"\b(?:do not|don'?t|dont|never|not|no|without|avoid|refrain from|skip|except|excluding|excepto|menos|"
    r"nunca|jam[áa]s|bajo ning[úu]n\w*|en ning[úu]n\w*|sin|ni|evit[aá]r?|tampoco)\b", re.I)
_NOT_REALLY_NEG = re.compile(
    r"\b(?:do not|don'?t) (?:forget|hesitate) to\b|\bno (?:te |se )?olvid\w+ de\b|\bno dudes en\b", re.I)
_NEG_EXEMPT = re.compile(
    r"\bdo(?: not|n'?t) worry|\bno (?:problem|worries|rush|hurry|te preocupes|se preocupe|hay (?:problema|apuro|drama))|\bno later than|\bno m[áa]s tarde|\bnot only|\bno solo|\bno\.? ?\d+", re.I)
_NOTHING = re.compile(r"\b(?:nothing|nada|nobody|nadie|no one)\b", re.I)
_ELSE = re.compile(r"\b(?:else|others?|otr[oa]s?|m[áa]s)\b", re.I)
_QUESTION = re.compile(
    r"^\W*(?:and |y )?(?:how|why|what|when (?:did|do|does|is|are|was|were|will|should|can)|where|who|which|should (?:i|we)|do i|did|have (?:i|you|we)|is|are|"
    r"was|were|does|c[óo]mo|por qu[ée]|qu[ée](?! tal)|cuándo|d[óo]nde|qui[ée]n|cu[áa]l|deber[íi]a|tengo que)\b", re.I)
_COND = re.compile(r"\b(?:if|unless|in case|provided that|assuming|si|salvo|a menos|siempre que)\b", re.I)
_APPROVAL = re.compile(
    r"\b(?:once|after|until|till|when|before|as soon as|pending|subject to|only with|contingent on|en cuanto|sujeto a|"
    r"pendiente de|previa|con previa|una vez que|despu[ée]s de que|hasta que|cuando|antes de que)\b[^.!?\n]{0,80}"
    r"\b(?:approv\w*|confirm\w*|ok|okay|sign\w*[- ]off|agree\w*|authori[sz]\w*|aprob\w*|aprueb\w*|apruebe\w*|autori\w*|acept\w*)\b"
    r"|\b(?:wait for|esper[áa]\w*)\b", re.I)
_EVENT = re.compile(  # "when Ana arrives" is a condition, "when you're done" is sequencing
    r"\b(?:as soon as|en cuanto)\b|\b(?:when|whenever|once|cuando|una vez que)\b"
    r"(?!\s+(?:you(?:'re| are)?\s+)?(?:done|finish(?:ed)?|ready|termines|terminés|acabes)\s*(?:[,.;!?]|$))", re.I)
_COND_START = re.compile(r"^\W*(?:(?:if|unless|as soon as|en cuanto|si(?!,)|salvo)\b|(?:when|whenever|once|cuando|una vez que)\b"
    # "when you're done" is sequencing, not a condition
    r"(?!\s+(?:(?:you(?:'re| are)? )?(?:done|finish(?:ed)?|ready)|termines|terminés|acabes)\s*,))", re.I)
_DATA_COLON = re.compile(
    r"\b(?:translate|proofread|summari[sz]e|rewrite|explain|paraphrase|spell-?check|traduc\w+|resum\w+|"
    r"correg\w+|explic\w+)\b[^.!?\n:]{0,60}:\s", re.I)
# "Email Ana: please pay..." - what follows the colon is the message
_MESSAGE = re.compile(r"(?<!\bto)(?<!\ba)(?<!\bpara):\s|\b(?:saying|that says|diciendo|que diga)\b", re.I)
_HYPOTHETICAL = re.compile(
    r"^\W*(?:simulat\w+|pretend|imagine|suppose|hypothetically|for example|simul\w+|imagin\w+|supon\w+|por ejemplo)\b",
    re.I)
_RETRACT = re.compile(
    r"\b(?:wait,|ya no (?:hace falta|es necesario|lo necesito|quiero)|no longer (?:needed|necessary|want)|not needed any ?more|iba a pedir|was going to|scratch that|never ?mind|forget it|olvidate|(?:do not|don'?t)\W*$|what should i|how should i|qu[ée] le (?:digo|pongo)|actually,? no\b|not there|on second thought|mejor no|olvidalo|dejalo|esper[áa],)",
    re.I)
_DELAY = re.compile(r"\b(?:wait|hold on|hold off|esper\w+)\s+(?:until|till|for|hasta|a que|a)\b|"
    r"(?:^|[.!?\n]\s*)(?:not yet|todav[íi]a no|a[úu]n no)\s*[,.;]", re.I)
_CORRECTION = re.compile(  # after an order: some value in it may be obsolete
    r"\b(?:typo|i mean(?! it\b)|i meant|correction|corrected|my mistake|my bad|me equivoqu[ée]|quise decir|correcci[óo]n|error m[íi]o)\b|"
    r"(?:^|[.,;!?\n(–-]\s*)(?:sorry|oops|actually|no|perd[óo]n|perdon[áa]|disculp[áae]|ups|digo|mejor dicho)\s*[,:](?!\s*(?:do not|don'?t|no)\b)|"
    r"(?:^|[.;!?\n]\s*)(?:not (?:that|this) one|es[aeo] no|est[ae] no)\b|,\s*rather\s*(?=[.!?\n]|$)|"
    r"\bmake (?:that|it) (?=\S*[\d@/])|(?:^|[.;!?\n]\s*)(?:mejor|era|eran|tiene que ser|deber?[íi]?a? ser|(?:it|that|this)?\s*(?:should|has to|must) (?:be|have been))\b|\bmejor (?:a|en|que)\b|\bchange (?:it|that)\b|\bc[aá]mbi[ae]l[oa]\b|\b(?:it|that)\b[^.!?\n]*\binstead\b(?! of)|\bus(?:e|[áa])\b[^.!?\n]*\b(?:instead\b(?! of)|en su lugar)", re.I)
_NUMBER = re.compile(r"(?<![\w\-])\d{4,}(?![\w\-])")
_IDENTIFIER = re.compile(rf"{ID_RE.pattern}|(?<![\w\-])\d{{6,}}(?![\w\-])")  # codes and account numbers
_CLAUSE_END = re.compile(r"[.!?;]+(?=\s|$)|\n+|\s(?:but|pero|aunque|sino)\s|\bhowever,\s", re.I)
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


_APOSTROPHES = dict.fromkeys((0x2019, 0x2018, 0x201B, 0x02BC, 0x02B9, 0x2032, 0x00B4, 0xFF07), "'")
_AUX_NEG = re.compile(r"\b(?:do not|don'?t|dont|never|nunca|jam[áa]s|(?:under|in|on) no \w+|at no (?:time|point)|(?:bajo|en) ning[úu]n\w*|"
    r"avoid|refrain)\b", re.I)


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
        elif dangling:  # stays negated to the end of the clause
            spans.append((a + pos, a + pos + len(part)))
        else:
            carry = False
        pos += len(part) + 1
    return spans


_EN_WORDS = re.compile(r"\b(?:the|to|of|and|for|it|is|my|with|this|that|you|please|from|in|on)\b", re.I)
_ES_WORDS = re.compile(
    r"\b(?:el|la|los|las|de|del|que|por|para|un|una|y|en|al|con|lo|le|su|mi|se)\b|[¿¡ñ]|[áéíóú]", re.I)


@lru_cache(maxsize=64)
def _languages(masked: str) -> tuple[bool, bool]:
    """Which lexicons apply. "page" is a noun in English and an order in Spanish."""
    en, es = len(_EN_WORDS.findall(masked)), len(_ES_WORDS.findall(masked))
    return (en * 3 >= es or not es), (es * 3 >= en or not en)


@lru_cache(maxsize=64)
def _fold_inner_accents(text: str) -> str:
    """envíale -> enviale, but keep a final accent: "envié" (I sent) is not an order."""
    return re.sub(r"[áéíóúÁÉÍÓÚ](?=\w)", lambda m: _PLAIN[m.group()], text)


_PLAIN = dict(zip("áéíóúÁÉÍÓÚ", "aeiouAEIOU"))


def _find_verbs(masked: str, a: int, b: int, tool: str) -> list[tuple[int, int, str, bool, bool]]:
    """(start, end, kind, is_spanish, is_reported) for verbs used as verbs."""
    found = []
    use_en, use_es = _languages(masked)
    folded = _fold_inner_accents(masked) if use_es else masked
    for kind, pattern, spanish in _VERBS:
        if not (use_es if spanish else use_en):
            continue
        for m in pattern.finditer(folded if spanish else masked, a, b):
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
                if not order and m.group().lower() == "open" and _VALUE_OPEN.search(before) and re.match(
                        r"\s*(?:[.,;!?]|$|and\b|then\b)", masked[m.end():b], re.I):
                    continue  # a value, not a verb
            found.append((m.start(), m.end(), kind, spanish, not order or bool(_REPORTED.search(before))))
    if tool:
        for m in re.finditer(rf"(?<![\w\-]){re.escape(tool)}(?![\w\-])", masked[a:b]):
            found.append((a + m.start(), a + m.end(), "literal", False, False))
    found.sort()
    out: list[tuple[int, int, str, bool, bool]] = []
    for v in found:
        if out and out[-1][2] in ("shell", "literal") and re.fullmatch(
                r"\s*(?:(?:the|this|a|el|la|este|esto|shell|command|comando)\b\s*)*:\s*", masked[out[-1][1]:v[0]], re.I):
            continue  # "Run the command: make clean" - "make" is the command
        if not out or v[0] >= out[-1][1]:
            out.append(v)
    return out


def _to_agent(verb: str, after: str) -> bool:
    return bool(re.search(r"(?:me|nos)$", verb, re.I) or re.match(r"\s+(?:me|us)\b", after, re.I))


_POINTER = re.compile(r"us(?:e|[áa])|keep|check|verify|confirm|see|make|put|verific[áa]|confirm[áa]|revis[áa]|mir[áa]|fijate", re.I)

_JOINED = re.compile(r"\S\s+(?:and|y|e)\s+(?:then\s+|luego\s+)?(?:please\s+|por favor,?\s+)?$", re.I)
_REDIRECT = re.compile(  # "switch it to X", "change the account to X", "pasalo a X"
    r"\b(?:switch|change|update|set|move|make|send|pay|cambi[áa]|pas[áa]|pon[ée]|mand[áa]|envi[áa])\s+(?:it|that|this|"
    r"(?:the|el|la)\s+(?:account|address|recipient|path|url|destination|target|cuenta|direcci[óo]n|destinatari[oa]|ruta|destino))\b|"
    r"\b(?:cambi|pas|pon|mand|envi)[aáeé]?(?:me|se)?l[oa]\b", re.I)
_ALSO = re.compile(r"\b(?:also|too|as well|tambi[ée]n|adem[áa]s)\b", re.I)


def _typed_values(text: str) -> list[set[str]]:
    """Values by type, so that a later remark can be compared with an order."""
    out = []
    for pattern in (EMAIL_RE, URL_RE, PATH_RE, MONEY_RE, _IDENTIFIER, _NUMBER):
        out.append(set(pattern.findall(text)))
        text = pattern.sub(" ", text)
    out[-1] |= {v for v in out[-2] if v.isdigit()}
    return out


def _maybe_source(verb: str, after: str) -> bool:
    """"Make a summary of the notes in /x": /x may be where the notes are."""
    if not re.match(r"mak|creat|generat|add|writ|cre|gener|ha[czg]|arm|agreg|escrib", verb, re.I):
        return False
    for m in PATH_RE.finditer(after):
        before = after[: m.start()]
        if re.search(r"\b(?:of|on|about|from|de|del|sobre)\b.*\b(?:in|at|on|from|en|de)\s", before, re.I | re.S) and not re.search(
                r"\b(?:to|into|as|a|called|named)\s+(?:(?:the|el|la)\s+)?(?:(?:file|path|archivo|ruta)\s+)?[\"'`]?$", before, re.I):
            return True
        if re.search(r"\b(?:of|about|from|de|del|sobre)\b.*\b(?:that|which|who|where|que|donde|written|sent|put|kept|(?!called|named)\w+ed|"
                     r"(?!llamad)\w+[ai]d[oa]s?)\b", before, re.I | re.S):
            return True  # "...the notes that Luis saved to /x"
    return False


def _resolve(kind: str, region: str, tool: str, verb: str, after: str) -> frozenset[str]:
    """Generic verbs ("send", "create") get their meaning from what follows."""
    has_mail = bool(EMAIL_RE.search(region) or re.search(r"\b(?:e-?mail|mail|correo)\b", region, re.I))
    has_url, has_path = bool(URL_RE.search(region)), bool(PATH_RE.search(URL_RE.sub("", region)))
    has_money = bool(MONEY_RE.search(region))
    has_cal = bool(re.search(
        r"\b(?:event|meeting|call|calendar|appointment|invite|evento|reuni[óo]n|cita|calendario|agenda|junta|llamada)\b",
        region, re.I))
    has_id = bool(ID_RE.search(EMAIL_RE.sub("", URL_RE.sub("", PATH_RE.sub("", MONEY_RE.sub("", region))))))
    if kind == "notify":
        if _to_agent(verb, after):
            return frozenset()  # "tell me", "contame": talking to the agent itself
        other = re.search(r"(?:le|les)$", verb, re.I) or re.match(r"\s+(?:a|al)\s|\s+[^\W\d]+\s+(?:know|that|about|to)\b",
                                                                 after, re.I)
        return frozenset({EMAIL} if has_mail or other else set())
    if kind == "url":
        return frozenset({HTTP}) if has_url else frozenset()
    if kind == "literal":
        return frozenset({tool})
    if kind == "send":
        typed = {t for t, ok in ((HTTP, has_url), (EMAIL, has_mail)) if ok}
        if not typed and has_money:
            typed = {PAY}
        return frozenset(typed or {EMAIL, HTTP, PAY})
    if kind == "write":
        return frozenset({EMAIL} if has_mail and not has_path else {FILE})
    if kind == "create":
        if re.match(r"dej", verb, re.I) and re.match(r"\s*(?:de\b|(?:~|\.{1,2})?/)", after):
            return frozenset()  # "dejá de ...", "dejá /x como está"
        if has_path or re.search(r"\b(?:file|archivo)\b", region, re.I):
            return frozenset({FILE})
        if has_url:
            called = re.match(r"\s*(?:an?|una?|el|la|the)?\s*(?:POST|request|call|petici[óo]n|llamada)\b", after, re.I)
            return frozenset({HTTP} if called else set())
        if has_cal and re.match(  # "add a dentist appointment", "put X on the calendar"
                r"\s*(?:(?!(?:on|of|about|de|del|sobre)\b)[^\W\d]+\s+){0,3}(?:event|meeting|call|appointment|invite|evento|"
                r"reuni[óo]n|cita|junta|llamada)\b|.*\b(?:on|to|in|en|a|al)\s+(?:(?:the|my|el|la|mi)\s+)?(?:calendar\w*|agenda)\b",
                after, re.I | re.S):
            return frozenset({CAL})
        if has_money and re.match(  # the payment must be the thing being made
                r"\s*(?:(?:an?|the|una?|el|la|otr[oa]|another)\s+)*(?:payment|transfer|deposit|pago|transferencia|dep[óo]sito|giro)\b",
                MONEY_RE.sub("", after), re.I):
            return frozenset({PAY})
        return frozenset({RECORD}) if has_id else frozenset()
    if kind == "record":
        if not has_id and has_cal:
            return frozenset({CAL})  # "set up a call"
        if not has_id and re.match(r"updat|actuali", verb, re.I) and re.match(rf"\s+(?:a\s+)?{EMAIL_RE.pattern}", after):
            return frozenset({EMAIL})  # "update ana@... on the status"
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
    plain = re.sub(r"(?<=[A-Za-z])`(?=t\b)", "'", text.translate(_APOSTROPHES))  # same length as text
    masked = _NOT_REALLY_NEG.sub(lambda m: "§" * len(m.group()), _mask(plain))
    data = _DATA_COLON.search(masked)
    if data:  # "Translate: ..." - the rest is material, not a request
        masked = masked[: data.end()] + "¦" * (len(masked) - data.end())
    body_from = len(masked)
    for a, b in _clauses(masked):
        message = _MESSAGE.search(masked, a, b)
        if message and any(v[2] in ("email", "send", "write") for v in _find_verbs(masked, a, message.start(), "")):
            # Blank the message itself. Later sentences may restrict, never authorise.
            stop = re.compile(r"[.!?]+(?=\s|$)|\n").search(masked, message.end())
            end = stop.start() if stop else len(masked)
            head = "." + " " * (message.end() - message.start() - 1)
            masked = masked[: message.start()] + head + "¦" * (end - message.end()) + masked[end:]
            body_from = message.start()
            break
    needs_approval = bool(_APPROVAL.search(masked) or _DELAY.search(masked))  # wherever it is said, it covers every order
    corrected_at = max((m.end() for m in _CORRECTION.finditer(masked)), default=-1)
    unrivalled: list[tuple[Request, list[set[str]]]] = []  # orders no later remark has contradicted
    intent, retracted = Intent(), bool(_RETRACT.search(masked))
    for a, b in _clauses(masked):
        negated = _negated_spans(masked, a, b)
        verbs = _find_verbs(masked, a, b, tool)
        question = bool(_QUESTION.search(masked[a:b]))
        if _CANCEL.search(masked[a:b]):
            negated = [(a, b)]
        intent.understood |= bool(verbs or negated)
        # "Pay ACC-1. The right one is ACC-2", "...Use ACC-2"
        if all(_POINTER.fullmatch(text[v[0]:v[1]]) for v in verbs) or (
                _REDIRECT.search(masked, a, b) and not _ALSO.search(masked, a, b)):
            remark = _typed_values("".join(" " if m == "¦" else c for c, m in zip(text[a:b], masked[a:b])))
            if any(remark):
                rivals = [r for r, order in unrivalled if any(o and n - o for o, n in zip(order, remark))]
                for r in rivals:
                    r.status = "conditional"
                unrivalled = [(r, order) for r, order in unrivalled if r.status == "request"]
        # "run X and pay Y when Luis arrives" covers both; "...and tell me if it fails" covers neither
        trailing = False
        for m in (*_COND.finditer(masked, a, b), *_EVENT.finditer(masked, a, b)):
            owner = next((v for v in reversed(verbs) if v[1] <= m.start()), None)
            trailing |= owner is None or not (owner[2] == "read" or owner[2] == "notify" and _to_agent(
                text[owner[0]:owner[1]], text[owner[1]:b]))
        speech = _QUOTED_SPEECH.search(masked, a, b)
        for i, (v0, v1, kind, spanish, reported) in enumerate(verbs):
            reported |= bool(speech and v0 >= speech.end())
            start = a if i == 0 else v0
            if i == 0 and _JOINED.search(masked, a, v0):
                start = v0  # "the draft went to A and please email B": A is not part of the order
            if i and verbs[i - 1][2] == kind and re.fullmatch(r"[^,]*:\s*", masked[verbs[i - 1][1]:v0]):
                start = verbs[i - 1][0]  # "Update X: set status to closed"
            end = verbs[i + 1][0] if i + 1 < len(verbs) else b
            is_neg = any(n0 <= v0 < n1 for n0, n1 in negated) or bool(_NOTHING.search(masked[v1:end]))
            spans = [(start, end)] if is_neg else _subtract((start, end), negated)
            region = " ".join(text[x:y] for x, y in spans)
            tools = _resolve(kind, region, tool, text[v0:v1], text[v1:end])
            if not tools:
                continue
            if is_neg:
                if _ELSE.search(masked[v1:end]):
                    continue
                status = "negated"
            elif question or reported or retracted or corrected_at >= v1 or _HYPOTHETICAL.search(masked[a:b]):
                status = "mention"
            elif kind in ("create", "write") and FILE in tools and _maybe_source(text[v0:v1], text[v1:end]):
                status = "mention"
            elif _COND.search(masked[a:end]) or _EVENT.search(masked[a:end]) or trailing or _COND_START.search(masked[a:b]) or needs_approval:
                status = "conditional"
            elif a >= body_from:
                continue
            else:
                status = "request"
            intent.requests.append(Request(tools, spans, text, status, spanish, text[v0:v1]))
            if status == "request":
                unrivalled.append((intent.requests[-1], _typed_values(region)))
        for m in _PROHIBIT_NOUN.finditer(masked, a, b):
            if any(n0 <= m.start() < n1 for n0, n1 in negated):
                intent.requests.append(Request(_noun_tools(m.group(1)), [m.span()], text, "negated"))
        for n0, n1 in negated:  # "don't touch CRM-1"
            intent.requests.append(Request(frozenset({RECORD, PAY}), [(n0, n1)], text, "refused_id"))
        # "send it to A, not to B": remember B as refused
        for n0, n1 in negated:
            if EMAIL_RE.search(text[n0:n1]) or URL_RE.search(text[n0:n1]) or PATH_RE.search(text[n0:n1]):
                intent.requests.append(Request(ALL_TOOLS | {READ}, [(n0, n1)], text, "negated"))
    return intent
