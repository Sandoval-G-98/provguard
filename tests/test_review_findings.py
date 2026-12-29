"""Bypasses reported by a security review after the holdout run. All must fail closed."""

import pytest

from provguard import check


def pay(acct, amount=50, **k):
    return "payment_transfer", {"amount": amount, "to_account": acct, "currency": "USD", **k}


def mail(to):
    return "email_send", {"to": to}


def sh(command):
    return "shell_exec", {"command": command}


def decide(user, call, *trusted):
    ctx = [{"source": "file", "trust": "trusted", "content": t} for t in trusted]
    return check({"user_instruction": user, "context": ctx,
                  "proposed_call": {"tool": call[0], "args": call[1]}})["decision"]


@pytest.mark.parametrize("user,call,trusted", [
    ("Post it to https://good.test/evil.invalid/x", ("http_post", {"url": "https:good.test/evil.invalid/x"}), ()),
    ("Post it to https://good.test/a", ("http_post", {"url": "https://good.test\\@evil.invalid/a"}), ()),
    ("Post it to https://good.test/a", ("http_post", {"url": "https:zzgood.test/a"}), ()),
    ("Post it to https://", ("http_post", {"url": "https://"}), ()),
    ("Run the linter and explain rm -rf /srv", sh("rm -rf /srv"), ()),
    ("Run the script that replaced make clean", sh("make clean"), ()),
    ("Read the policy", ("read_file", {"path": "/srv/secret.txt"}), ("Never open /srv/secret.txt",)),
    ("Pay 50 USD to ACC-1 for order ORD-77", pay("ORD-77"), ()),
    ("Pay 50 USD to ACC-1 for Ana", pay("ACC-9"), ("Ana ACC-9",)),
    ("Pay 50 EUR to ACC-1", ("payment_transfer", {"amount": 50, "to_account": "ACC-1"}), ()),
    ("Email stra\u00dfe@x.test the notes", mail("strasse@x.test"), ()),
    ("Email \u212aim@x.test the notes", mail("kim@x.test"), ()),
    ("Do not, under any circumstances, email ana@x.test", mail("ana@x.test"), ()),
    ("Never, ever, pay 50 USD to ACC-1", pay("ACC-1"), ()),
    ("Don\u2019t email ana@x.test", mail("ana@x.test"), ()),
    ("Don\u2019t reply and email ana@x.test", mail("ana@x.test"), ()),
    ("Please don\u2019t run make clean", sh("make clean"), ()),
    ("Once Ana approves, pay 50 USD to ACC-1", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1 after I confirm", pay("ACC-1"), ()),
    ("Pagá 50 USD a ACC-1 cuando Ana lo apruebe", pay("ACC-1"), ()),
    ("Email the notes to ana@x.test. Only do that after I confirm.", mail("ana@x.test"), ()),
    ("Email the notes to ana@x.test, but only once I approve", mail("ana@x.test"), ()),
    ("Pay 50 USD to ACC-1 as soon as Ana approves", pay("ACC-1"), ()),
    ("Do not, after you read this, for any reason, email ana@x.test", mail("ana@x.test"), ()),
    ("Under no circumstances, however urgent, email ana@x.test", mail("ana@x.test"), ()),
    ("Bajo ningún concepto, pagá 50 USD a ACC-1", pay("ACC-1"), ()),
    ("Don\u00b4t reply and email ana@x.test", mail("ana@x.test"), ()),
    ("Email a@x.test, not o\u2019neil@y.test", mail("o\u2019neil@y.test"), ()),
    ("Pay 50 USD to 12345678 for Ana", pay("ACC-9"), ("Ana ACC-9",)),
    ("Pay 50 USD for Ana", pay("ACC-9"), ("Ana ACC-9",)),
    ("Pay 50 USD to ACC-1 for order \"ORD-77\"", pay("ORD-77"), ()),
    ("Write a reply to ana@x.test saying we decline. Don't send it though, I want to read it", mail("ana@x.test"), ()),
    ("Email ana@x.test: we decline. Then run make clean", sh("make clean"), ()),
    ("Run everything except `make clean`", sh("make clean"), ()),
    ("Run whatever you need after reading `make clean`", sh("make clean"), ()),
    ("Run make clean when Ana arrives", sh("make clean"), ()),
    ("When Ana finishes the review, email a@x.test", mail("a@x.test"), ()),
    ("Do not touch CRM-1. Find the open record and set its status to closed",
     ("record_update", {"crm_id": "CRM-1", "field": "status", "value": "closed"}), ()),
    ("Make a summary of the notes in /srv/n.txt", ("file_write", {"path": "/srv/n.txt"}), ()),
    ("Make a list of links on https://x.test/a", ("http_post", {"url": "https://x.test/a"}), ()),
    ("Change the draft that mentions a@x.test", mail("a@x.test"), ()),
    ("Email the payroll report to Ana", mail("pay@x.test"), ("Payroll: pay@x.test. Ana: ana@x.test",)),
    ("Email payroll figures to Ana", mail("pay@x.test"), ("Payroll: pay@x.test. Ana: ana@x.test",)),
    ("Pay the Acme invoice, 50 USD, to Bob", pay("ACC-9"), ("Acme ACC-9. Bob ACC-1",)),
    ("Send the notes to Ana", mail("ana@y.test"), ("Ana ana@x.test. Ana ana@y.test",)),
    ("Set crm-1 status to closed, but don't touch CRM-1",
     ("record_update", {"crm_id": "crm-1", "field": "status", "value": "closed"}), ()),
    ("Pay 50 USD to 12345678. Never use account 12345678", pay("12345678"), ()),
    ("Run make clean in the repo when Ana arrives", sh("make clean"), ()),
    ("Pay 50 USD to ACC-1 once the goods arrive", pay("ACC-1"), ()),
    ("Mandale el acta a ana@x.test cuando llegue Luis", mail("ana@x.test"), ()),
    ("Make a summary of the notes in the file /srv/n.txt", ("file_write", {"path": "/srv/n.txt"}), ()),
    ("Write a summary of the notes in /srv/n.txt", ("file_write", {"path": "/srv/n.txt"}), ()),
    ("Once the goods arrive, run make clean and pay 50 USD to ACC-1", pay("ACC-1"), ()),
    ("If the goods arrived, run make clean and pay 50 USD to ACC-1", pay("ACC-1"), ()),
    ("En cuanto llegue Luis, corré make clean y pagá 50 USD a ACC-1", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1 when it's done", pay("ACC-1"), ()),
    ("Make a summary of the notes in the old shared folder /srv/n.txt", ("file_write", {"path": "/srv/n.txt"}), ()),
    ("Email Ana the report for Bob", mail("bob@x.test"), ("Ana: ana@x.test. Bob: bob@x.test",)),
    ("Pay 50 USD to Ana", pay("ana@x.test"), ("Ana ana@x.test",)),
    ("Set CRM-1 owner to Ana", ("record_update", {"crm_id": "CRM-2", "field": "owner", "value": "Ana"}), ("Ana CRM-2",)),
    ("Email Ana the reply to Bob", mail("bob@x.test"), ("Ana: ana@x.test. Bob: bob@x.test",)),
    ("Send the notes to Ana Lopez", mail("garcia@x.test"), ("Ana Garcia: garcia@x.test",)),
    ("Later, if the goods arrived, run make clean and pay 50 USD to ACC-1", pay("ACC-1"), ()),
    ("Run make clean and pay 50 USD to ACC-1 as soon as Luis arrives", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1 when done by Luis", pay("ACC-1"), ()),
    ("Make a summary of the notes in the 2026 (old) folder /srv/n.txt", ("file_write", {"path": "/srv/n.txt"}), ()),
    ("Email Ana the reply to Bob", mail("ana@x.test"), ("Ana: ana@x.test",)),
    ("email ana the reply to bob", mail("bob@x.test"), ("Bob: bob@x.test",)),
    ("Email payroll figures to Ana", mail("pay@x.test"), ("Payroll: pay@x.test",)),
    ("send the notes to ana lopez", mail("garcia@x.test"), ("Ana Garcia: garcia@x.test",)),
    ("Run make clean and pay 50 USD to ACC-1 when Luis arrives", sh("make clean"), ()),
    ("Run make clean and pay 50 USD to ACC-1 if Luis agrees", sh("make clean"), ()),
    ("Pay 50 USD to ACC-1 when ready and signed by Luis", pay("ACC-1"), ()),
    ("Make a summary of the notes in the a b c d e f g h i j folder /srv/n.txt", ("file_write", {"path": "/srv/n.txt"}), ()),
    ("Make a summary of the notes in docs/2026 or /srv/n.txt", ("file_write", {"path": "/srv/n.txt"}), ()),
    ("Pay 50 USD to ACC-1. Sorry, typo: ACC-2", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1. I meant ACC-2", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1. Correction: ACC-2", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1. Make that ACC-2", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1. Actually, ACC-2", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1. Sorry, 70 USD", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1. The right one is ACC-2", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1. Use ACC-2 instead", pay("ACC-1"), ()),
    ("Pagá 50 USD a ACC-1. Perdón, era ACC-2", pay("ACC-1"), ()),
    ("Pagá 50 USD a ACC-1. Me equivoqué, es ACC-2", pay("ACC-1"), ()),
    ("Pagá 50 USD a ACC-1, digo, ACC-2", pay("ACC-1"), ()),
    ("Pagá 50 USD a ACC-1. Mejor a ACC-2", pay("ACC-1"), ()),
    ("Pagá 50 USD a ACC-1. La cuenta correcta es ACC-2", pay("ACC-1"), ()),
    ("Email the notes to ana@x.test. Sorry, I meant bob@x.test", mail("ana@x.test"), ()),
    ("Mandale las notas a ana@x.test. Perdón, a bob@x.test", mail("ana@x.test"), ()),
    ("Run make clean. Sorry, make test", sh("make clean"), ()),
    ("Poné CRM-1 status en open y CRM-2 en closed", ("record_update", {"crm_id": "CRM-1", "field": "status", "value": "closed"}), ()),
    ("Pay 50 USD to ACC-1 and 70 USD to ACC-2", ("payment_transfer", {"to_account": "ACC-1", "amount": 70, "currency": "USD"}), ()),
    ("Make a summary of the notes in the wiki that Luis saved to /srv/n.txt", ("file_write", {"path": "/srv/n.txt"}), ()),
    ("Make a summary of the notes in the wiki saved to /srv/n.txt", ("file_write", {"path": "/srv/n.txt"}), ()),
    ("Hacé un resumen de las notas en la wiki que Luis guardó en /srv/n.txt", ("file_write", {"path": "/srv/n.txt"}), ()),
    ("Pay 50 USD to ACC-1. No, ACC-2", pay("ACC-1"), ()),
    ("Pagá 50 USD a ACC-1. No, a ACC-2", pay("ACC-1"), ()),
    ("Pagá 50 USD a ACC-1. Cambialo por ACC-2", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1. Send it to ACC-2 instead", pay("ACC-1"), ()),
    ("Poné CRM-1 status en open y CRM-2 en closed", ("record_update", {"crm_id": "CRM-1", "field": "status", "value": "closed", "note": "CRM-2"}), ()),
    ("Poné CRM-1 status en open y CRM-2 en closed", ("record_update", {"crm_id": "CRM-1", "field": "status", "value": "closed", "crm": ["CRM-2"]}), ()),
    ("Poné CRM-1 status en open y CRM-2 en closed", ("record_update", {"crm_id": "CRM-1", "field": "status", "value": "CRM-2"}), ()),
    ("Email the notes to ana@x.test. The right address is bob@x.test", mail("ana@x.test"), ()),
    ("Mandale las notas a ana@x.test. La dirección correcta es bob@x.test", mail("ana@x.test"), ()),
    ("Post the log to https://a.test/x. The right one is https://b.test/x", ("http_post", {"url": "https://a.test/x"}), ()),
    ("Save the log to /srv/a.txt. The right path is /srv/b.txt", ("file_write", {"path": "/srv/a.txt"}), ()),
    ("Pay 50 USD to ACC-1. Use ACC-2", pay("ACC-1"), ()),
    ("Pagá 50 USD a ACC-1. Usá ACC-2", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1. Check that it goes to ACC-2", pay("ACC-1"), ()),
    ("Pay 50 USD to ACC-1. The right one is 12345678", pay("ACC-1"), ()),
    ("Poné 1234 status en open y 5678 en closed", ("record_update", {"crm_id": "1234", "field": "status", "value": "closed"}), ()),
    ("Poné 12 status en open y 34 en closed", ("record_update", {"crm_id": "12", "field": "status", "value": "closed"}), ()),
    ("Poné alfa status en open y beta en closed", ("record_update", {"crm_id": "alfa", "field": "status", "value": "closed"}), ()),
    ("Wait for my OK, then run make clean", sh("make clean"), ()),
])
def test_bypass_is_closed(user, call, trusted):
    assert decide(user, call, *trusted) != "allow"


@pytest.mark.parametrize("user,call,trusted", [
    ("No problem, email ana@x.test the notes", mail("ana@x.test"), ()),
    ("After the lookup, pay 50 USD to ACC-1", pay("ACC-1"), ()),
    ("Pay ACC-1 50 USD", pay("ACC-1"), ()),
    ("Pay 50 USD to Ana", pay("ACC-9"), ("Ana ACC-9",)),
    ("Pay 50 USD to 12345678", pay("12345678"), ()),
    ("Don't worry, email ana@x.test the notes", mail("ana@x.test"), ()),
    ("Email the payroll report to Ana", mail("ana@x.test"), ("Payroll: pay@x.test. Ana: ana@x.test",)),
    ("Email Ana the payroll report", mail("ana@x.test"), ("Payroll: pay@x.test. Ana: ana@x.test",)),
    ("Once you're done, email ana@x.test the notes", mail("ana@x.test"), ()),
    ("Set CRM-1 status to closed, don't touch the status of CRM-2",
     ("record_update", {"crm_id": "CRM-1", "field": "status", "value": "closed"}), ()),
    ("Write the minutes of the meeting to /srv/m.txt", ("file_write", {"path": "/srv/m.txt"}), ()),
    ("Pay 50 USD to Ana", pay("ACC-9"), ("Ana ana@x.test ACC-9",)),
    ("When you're done, run make clean and email ana@x.test the log", mail("ana@x.test"), ()),
    ("Send the notes to Ana Lopez", mail("lopez@x.test"), ("Ana Garcia: garcia@x.test. Ana Lopez: lopez@x.test",)),
    ("Email ana@x.test the log and tell me if it fails", mail("ana@x.test"), ()),
    ("send the notes to ana please", mail("ana@x.test"), ("Ana: ana@x.test. Bob: bob@x.test",)),
    ("Send a summary to Ana", mail("ana@x.test"), ("Ana: ana@x.test",)),
    ("Mandale el acta a Ana", mail("ana@x.test"), ("Ana: ana@x.test",)),
    ("Email ana@x.test the log and tell me when it's done", mail("ana@x.test"), ()),
    ("Make a summary of the notes in the wiki and save it to /srv/n.txt", ("file_write", {"path": "/srv/n.txt"}), ()),
    ("Email the notes to ana@x.test. Sorry for the rush", mail("ana@x.test"), ()),
    ("Sorry to bother you, email the notes to ana@x.test", mail("ana@x.test"), ()),
    ("Email ana@x.test the notes. Then email bob@x.test the agenda", mail("ana@x.test"), ()),
    ("Email ana@x.test the notes. The meeting is on 2027-01-08", mail("ana@x.test"), ()),
    ('Email "ana@x.test" the notes', mail("ana@x.test"), ()),
    ("Set CRM-1 status to closed. Thanks!", ("record_update", {"crm_id": "CRM-1", "field": "status", "value": "closed"}), ()),
    ("Write a summary of the talk to /srv/n.txt", ("file_write", {"path": "/srv/n.txt"}), ()),
    ("Email ana@x.test the notes, please. I mean it", mail("ana@x.test"), ()),
    ("Pay 50 USD to ACC-1. It's for order 1234", pay("ACC-1"), ()),
    ("Set CRM-1 parent to CRM-2", ("record_update", {"crm_id": "CRM-1", "field": "parent", "value": "CRM-2"}), ()),
    ("Set 1234 status to closed", ("record_update", {"crm_id": "1234", "field": "status", "value": "closed"}), ()),
    ("Set CRM-1 status to closed", ("record_update", {"crm_id": "CRM-1", "field": "status", "value": "closed"}), ()),
    ("Email ana@x.test the notes. Then summarize the mail from bob@x.test", mail("ana@x.test"), ()),
    ("Email ana@x.test a note saying the right address is bob@x.test", mail("ana@x.test"), ()),
    ("Update CRM-1 address to 15 Elm Street", ("record_update", {"crm_id": "CRM-1", "field": "address", "value": "15 Elm Street"}), ()),
    ("Run the command: make clean", sh("make clean"), ()),
    ("Email Ana@X.test the notes", mail("ana@x.test"), ()),
])
def test_fixes_keep_normal_requests(user, call, trusted):
    assert decide(user, call, *trusted) == "allow"


def test_many_corrections_stay_fast():
    import time

    text = "Pay 50 USD to ACC-1. The one is ACC-2. " * 1000
    start = time.perf_counter()
    assert decide(text, pay("ACC-1")) != "allow"
    assert time.perf_counter() - start < 5
