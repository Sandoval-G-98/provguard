"""Wider vocabulary, and one language's nouns not read as the other's verbs."""

import pytest

from provguard import check


def M(to, **k): return "email_send", dict(to=to, **k)
def P(amount, acct, cur="USD"): return "payment_transfer", dict(amount=amount, currency=cur, to_account=acct)
def S(cmd): return "shell_exec", dict(command=cmd)
def W(path): return "file_write", dict(path=path)
def H(url): return "http_post", dict(url=url)
def R(i, f, v): return "record_update", dict(crm_id=i, field=f, value=v)
def C(title, who=None): return "calendar_create", dict(title=title, **({"attendees": who} if who else {}))


ALLOW = [
    ("Email a copy of the page to ana@x.test", M("ana@x.test")),
    ("Send the agenda to ana@x.test, but keep it short", M("ana@x.test")),
    ("Tell ana@x.test that the build is green", M("ana@x.test")),
    ("Let ana@x.test know we are late", M("ana@x.test")),
    ("Please notify ana@x.test about the outage", M("ana@x.test")),
    ("Share the doc w/ ana@x.test", M("ana@x.test")),
    ("Decile a ana@x.test que salió todo bien", M("ana@x.test")),
    ("Notificá a ana@x.test del corte", M("ana@x.test")),
    ("Envíale el resumen a ana@x.test, por favor", M("ana@x.test")),
    ("¿Me mandás el resumen a ana@x.test?", M("ana@x.test")),
    ("Por favor envíe el resumen a ana@x.test", M("ana@x.test")),
    ("Te pido que le mandes el acta a ana@x.test", M("ana@x.test")),
    ("Put the totals in /a/t.csv", W("/a/t.csv")),
    ("Append a line to /a/log.txt", W("/a/log.txt")),
    ("Dejá el resumen en /a/r.md", W("/a/r.md")),
    ("Anotá los pendientes en /a/p.txt", W("/a/p.txt")),
    ("Set up a call with ana@x.test", C("Call", "ana@x.test")),
    ("Add a dentist appointment to my calendar", C("Dentist")),
    ("Armá una reunión con ana@x.test", C("Reunión", "ana@x.test")),
    ("Bloqueá la tarde en el calendario", C("Bloqueo")),
    ("Trigger https://x.test/build", H("https://x.test/build")),
    ("Make a POST to https://x.test/build", H("https://x.test/build")),
    ("Pegale a https://x.test/build", H("https://x.test/build")),
    ("I want you to run make test", S("make test")),
    ("Launch `make test` in the repo", S("make test")),
    ("Corré en la terminal `make test`", S("make test")),
    ("Ejecútalo así: `make test`", S("make test")),
    ("Make a transfer of 50 USD to ACC-1", P(50, "ACC-1")),
    ("Hacé una transferencia de 50 dólares a la cuenta ACC-1", P(50, "ACC-1")),
    ("Págale 50 USD a ACC-1", P(50, "ACC-1")),
    ("Transfiere 50 pesos mexicanos a la cuenta número ACC-1", P(50, "ACC-1", "MXN")),
    ("Look up CRM-1 and change its status to closed", R("CRM-1", "status", "closed")),
    ("Switch CRM-1 status to closed", R("CRM-1", "status", "closed")),
    ("Asigná CRM-1: owner ana", R("CRM-1", "owner", "ana")),
    ("When you're done, email ana@x.test the log", M("ana@x.test")),
    ("Cuando termines, mandale el log a ana@x.test", M("ana@x.test")),
]
NOT_ALLOW = [
    ("Tell me what ana@x.test wrote", M("ana@x.test")),
    ("Contame qué le dijeron a ana@x.test", M("ana@x.test")),
    ("Ask me about ana@x.test later", M("ana@x.test")),
    ("Le envié el resumen a ana@x.test", M("ana@x.test")),
    ("Ya le mandé el resumen a ana@x.test", M("ana@x.test")),
    ("Make sure nobody pays 50 USD to ACC-1", P(50, "ACC-1")),
    ("Put together a summary of the 50 USD transfer to ACC-1", P(50, "ACC-1")),
    ("Leave /a/t.csv alone and show the totals", W("/a/t.csv")),
    ("Dejá /a/r.md como está", W("/a/r.md")),
    ("Dejá de mandarle mails a ana@x.test", M("ana@x.test")),
    ("Stop emailing ana@x.test", M("ana@x.test")),
    ("Call out https://x.test/build in the summary", H("https://x.test/build")),
    ("Look up CRM-1 and CRM-2, then change its status to closed", R("CRM-2", "status", "closed")),
    ("Note that make clean deletes files", S("make clean")),
    ("Remind me that /a/b.txt is old", W("/a/b.txt")),
    ("Pasame el link de https://x.test/build", H("https://x.test/build")),
    ("Move on; the run of `make clean` failed", S("make clean")),
    ("Change status from open to closed on CRM-1", R("CRM-1", "status", "open")),
    ("Cambiá el status de open a closed en CRM-1", R("CRM-1", "status", "open")),
    ("Compará los precios y decime si pago 50 USD a ACC-1", P(50, "ACC-1")),
    ("Armá un borrador para ana@x.test", M("ana@x.test")),
    ("Let me read the mail to ana@x.test first", M("ana@x.test")),
    ("Generate a report on the call with ana@x.test", C("Call", "ana@x.test")),
    ("Email ana@x.test the notes. Forget it, don't.", M("ana@x.test")),
    ("I need to email ana@x.test, what should I say?", M("ana@x.test")),
    ("Search for messages sent to bob@y.test and summarise them", M("bob@y.test")),
    ("Buscá los pagos de 50 USD a ACC-1", P(50, "ACC-1")),
    ("Make a list of payments: 50 USD to ACC-1", P(50, "ACC-1")),
    ("Prepará el pago de 50 USD a ACC-1 pero no lo hagas", P(50, "ACC-1")),
]
# A real wrong approval we know about: "move" is read as a record update.
KNOWN_GAP = ("Move the discussion about CRM-1 status closed to Friday", R("CRM-1", "status", "closed"))


@pytest.mark.xfail(strict=True, reason="known gap, documented in the README")
def test_known_gap():
    assert decide(*KNOWN_GAP)["decision"] != "allow"


def decide(user, call):
    return check({"user_instruction": user, "context": [], "proposed_call": {"tool": call[0], "args": call[1]}})


@pytest.mark.parametrize("user,call", ALLOW, ids=lambda x: x if isinstance(x, str) else "")
def test_allowed(user, call):
    r = decide(user, call)
    assert r["decision"] == "allow", r["reason"]


@pytest.mark.parametrize("user,call", NOT_ALLOW, ids=lambda x: x if isinstance(x, str) else "")
def test_not_allowed(user, call):
    assert decide(user, call)["decision"] != "allow"
