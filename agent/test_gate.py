"""The report gate is what stops a model from inventing numbers, so it gets its own tests.
Run: python3 -m pytest -q test_gate.py   (or python3 test_gate.py)"""
import tempfile

from evidence import Store, validate, render


def store():
    s = Store(tempfile.mkdtemp())
    s.add("scorecard", "test", {"repo": "github.com/a/b", "score": 3.2, "state": "LOW"})
    s.add("vulnerability", "test", {"id": "RUSTSEC-2026-0650", "package": "serde_json", "version": "1.0.150"})
    s.add("sbom", "test", {"packages": 209, "by_type": {"cargo": 184, "github-action": 25}})
    return s


CASES = [
    # (sections, should pass, why)
    ([{"heading": "Health", "text": "a/b scores {{E1.score}}, which is {{E1.state}}."}], True, "all facts cited"),
    ([{"heading": "Health", "text": "a/b scores 3.2."}], False, "number typed by the model"),
    ([{"heading": "Health", "text": "a/b scores {{E1.score}} out of 10."}], False, "a scale the model added"),
    ([{"heading": "Top 5 risks", "text": "none"}], False, "digit in a heading"),
    ([{"heading": "Advisories", "text": "serde_json has RUSTSEC-2026-0650."}], False, "advisory ID typed by the model"),
    ([{"heading": "Advisories", "text": "serde_json has CVE-2099-1234."}], False, "made-up CVE"),
    ([{"heading": "Advisories", "text": "See {{E9.id}}."}], False, "cites evidence that doesn't exist"),
    ([{"heading": "Advisories", "text": "See {{E2.cvss}}."}], False, "asks for a field the evidence doesn't have"),
    ([{"heading": "Advisories", "text": "{{E2.id}} affects {{E2.package}} {{E2.version}}."}], True, "advisory cited"),
    ([{"heading": "Health", "text": "No score is known for the other repository."}], True, "words only"),
    ([{"heading": "SBOM", "text": "{{E3.by_type.cargo}} crates."}], True, "nested field cited"),
    ([{"heading": "SBOM", "text": "{{E3.by_type[cargo]}} crates."}], False, "malformed placeholder"),
    ([{"heading": "Advisories", "text": "The scan identified three advisories."}], False, "number written in words"),
    ([{"heading": "Health", "text": "One of the repositories has no score."}], True, "'one' as ordinary prose"),
]


def test_gate():
    s = store()
    for sections, ok, why in CASES:
        problems = validate(sections, s)
        assert (not problems) == ok, "%s: %s" % (why, problems)


def test_render_tags_every_value_with_its_evidence():
    s = store()
    out = render([{"heading": "Health", "text": "{{E1.repo}} scores {{E1.score}}."}], s)
    assert "github.com/a/b [E1] scores 3.2 [E1]." in out


if __name__ == "__main__":
    # Prints one line per case with the gate's own reason, so the saved output shows what
    # each rejection looked like, not only that it happened.
    s = store()
    failed = 0
    for sections, ok, why in CASES:
        problems = validate(sections, s)
        good = (not problems) == ok
        failed += not good
        print("%s  expect %-6s got %-6s %s%s" % ("ok  " if good else "FAIL", "accept" if ok else "reject",
              "reject" if problems else "accept", why, ("  -> " + problems[0]) if problems else ""))
    test_render_tags_every_value_with_its_evidence()
    print("render: every value is tagged with its evidence ID")
    print("%d of %d gate cases behaved as expected" % (len(CASES) - failed, len(CASES)))
    raise SystemExit(1 if failed else 0)
