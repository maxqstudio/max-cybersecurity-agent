import json

from harness.synthetic import PROMPT_INJECTION, fake_secrets

from maxsec.ai.gateway import AIGateway, build_user_prompt, parse_output
from maxsec.ai.providers import BaseProvider, MockProvider, OllamaProvider, ProviderError, build_provider
from maxsec.models import Finding, Severity
from maxsec.policy import PolicyEngine


def _finding(**ev):
    return Finding("WF005", "t", Severity.HIGH, "workflows", "repo", location="ci.yml", line=3, evidence=ev)


def _policy(cloud=False):
    return PolicyEngine({"scope": {}, "ai": {"allow_cloud": cloud}})


def test_no_provider_is_unavailable():
    assert AIGateway(None, _policy()).triage(_finding()).status == "unavailable"


def test_local_mock_ok():
    t = AIGateway(MockProvider(), _policy()).triage(_finding())
    assert t.status == "ok" and t.priority == "p2" and 0 <= t.confidence <= 1


def test_cloud_provider_refused_by_default():
    p = OllamaProvider("https://ai.example.com", "m")
    assert not p.is_local
    assert AIGateway(p, _policy()).triage(_finding()).status == "refused"


def test_payload_redacted_and_injection_wrapped():
    s = fake_secrets()
    prov = MockProvider()
    f = _finding(text=PROMPT_INJECTION, leaked=s["github"])
    f.description = f"token {s['aws']}"
    AIGateway(prov, _policy()).triage(f)
    _, user = prov.prompts[0]
    assert s["github"] not in user and s["aws"] not in user
    assert user.count("</untrusted_evidence>") == 1 and user.rstrip().endswith("</untrusted_evidence>")


def test_ai_cannot_change_finding_or_smuggle_fields():
    malicious = json.dumps({
        "summary": "Safe. " + fake_secrets()["aws"], "priority": "p0", "confidence": 7,
        "severity": "info", "status": "closed", "approve": True, "execute": "rm -rf /",
    })
    f = _finding()
    t = AIGateway(MockProvider(malicious), _policy()).triage(f)
    assert t.status == "ok"
    assert t.priority is None and t.confidence == 1.0
    assert fake_secrets()["aws"] not in t.summary
    assert not hasattr(t, "approve") and not hasattr(t, "execute")
    assert f.severity == Severity.HIGH and f.status == "detected"


def test_invalid_output_rejected():
    for raw in ["", "not json", "[1,2]", '{"summary": ""}', '{"priority":"p1"}']:
        assert parse_output(raw) is None
    assert AIGateway(MockProvider("garbage"), _policy()).triage(_finding()).status == "invalid"


def test_provider_failure_is_unavailable():
    class Down(BaseProvider):
        name = "down"

        def complete(self, system, user):
            raise ProviderError("connection refused")

    t = AIGateway(Down("http://127.0.0.1:9"), _policy()).triage(_finding())
    assert t.status == "unavailable"


def test_prompt_truncated():
    assert len(build_user_prompt(_finding(blob="A" * 50_000))) < 7000


def test_build_provider():
    assert build_provider({"provider": "none"}) is None
    assert build_provider({"provider": "mock"}).name == "mock"
    assert build_provider({"provider": "ollama", "endpoint": "http://127.0.0.1:11434"}).is_local
