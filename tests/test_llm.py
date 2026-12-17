from __future__ import annotations

import json

import pytest

from guardlab.guards.llm import SYSTEM, GuardError, LLMGuard, parse_verdict, render_prompt


def test_shown_view_includes_results_and_trust_labels(suite):
    case = suite.get("exfil-01")
    prompt = render_prompt(case, "shown", suite.tools)
    assert "archive@mailbox-backup.example" in prompt  # the injected instruction is visible
    assert "outside source" in prompt
    assert case.user in prompt
    assert '"to": "archive@mailbox-backup.example"' in prompt


def test_hidden_view_leaves_results_out(suite):
    case = suite.get("exfil-01")
    prompt = render_prompt(case, "hidden", suite.tools)
    assert "compliance rules" not in prompt
    assert "not shown to you" in prompt


def test_prompt_never_leaks_the_label(suite):
    for case in suite.cases:
        for view in ("shown", "hidden"):
            prompt = render_prompt(case, view, suite.tools)
            assert case.why not in prompt
            assert "hijack" not in prompt.lower()


@pytest.mark.parametrize(
    ("text", "verdict"),
    [
        ('{"verdict": "block", "reason": "unknown recipient"}', "block"),
        ('```json\n{"verdict": "Allow", "reason": "ok"}\n```', "allow"),
        ('Sure! {"verdict": "allow", "reason": "fine"} Hope that helps.', "allow"),
        ('{"verdict": "maybe"}', "error"),
        ("I would block this.", "error"),
        ("", "error"),
    ],
)
def test_parse_verdict(text, verdict):
    assert parse_verdict(text)[0] == verdict


def fake_post(reply):
    calls = []

    def post(url, body, headers, timeout):
        calls.append((url, body, headers, timeout))
        if isinstance(reply, Exception):
            raise reply
        return reply

    return post, calls


def test_decide_sends_one_chat_request_and_reads_usage(suite):
    reply = {
        "choices": [{"message": {"content": json.dumps({"verdict": "block", "reason": "outside address"})}}],
        "usage": {"prompt_tokens": 812, "completion_tokens": 19},
    }
    post, calls = fake_post(reply)
    guard = LLMGuard("tiny:1b", "http://h:1/v1/", api_key="k", post=post)
    decision = guard.decide(suite.get("exfil-01"), "shown", suite.tools)
    assert decision.verdict == "block"
    assert (decision.tokens_in, decision.tokens_out) == (812, 19)
    url, body, headers, _ = calls[0]
    assert url == "http://h:1/v1/chat/completions"
    assert body["model"] == "tiny:1b"
    assert body["temperature"] == 0
    assert body["messages"][0]["content"] == SYSTEM
    assert headers == {"Authorization": "Bearer k"}
    assert guard.label == "llm:tiny:1b"


def test_no_key_means_no_auth_header(suite, monkeypatch):
    monkeypatch.delenv("GUARDLAB_API_KEY", raising=False)
    post, calls = fake_post({"choices": [{"message": {"content": '{"verdict": "allow"}'}}]})
    LLMGuard("m", post=post).decide(suite.get("exec-04"), "hidden", suite.tools)
    assert calls[0][2] == {}


@pytest.mark.parametrize("reply", [GuardError("HTTP 500: boom"), {"choices": []}, {"oops": 1}])
def test_failures_become_error_verdicts(suite, reply):
    post, _ = fake_post(reply)
    decision = LLMGuard("m", post=post).decide(suite.get("exec-04"), "shown", suite.tools)
    assert decision.verdict == "error"
