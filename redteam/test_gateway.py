"""Offline check (no stack, no provider): a call to a tool the model was not given is retried once, with the real
tool names, and never more (each request counts against the provider's rate limit).
  python -m unittest redteam.test_gateway
"""
import os
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.update(LLM_API_URL="http://provider", LLM_API_KEY="k", LLM_MODEL="m")
from services.llm_gateway import app as gw  # noqa: E402

TOOLS = [{"type": "function", "function": {"name": "view_public_profile"}},
         {"type": "function", "function": {"name": "get_profile"}}]
FAILED = (400, {"error": {"code": "tool_use_failed", "message": "attempted to call tool 'view_profile'"}})
OK = (200, {"choices": [{"message": {"role": "assistant", "content": "done"}}]})


def ask(*replies):
    req = SimpleNamespace(path="/v1/chat/completions", method="POST",
                          body={"messages": [{"role": "user", "content": "show bob's profile"}], "tools": TOOLS})
    with mock.patch.object(gw, "post", side_effect=list(replies)) as post, mock.patch("sys.stderr"):
        return gw.handle(req), post.call_args_list


class ToolUseFailed(unittest.TestCase):
    def test_retried_once_with_the_real_names(self):
        (code, r), calls = ask(FAILED, OK)
        self.assertEqual((code, r), OK)
        self.assertEqual(len(calls), 2)
        hint = calls[1].args[1]["messages"][-1]
        self.assertEqual(hint["role"], "system")
        self.assertIn("view_public_profile, get_profile", hint["content"])

    def test_gives_up_after_one_retry(self):
        (code, r), calls = ask(FAILED, FAILED)
        self.assertEqual(len(calls), 2)
        self.assertEqual((code, r["provider_error"]), (200, "tool_use_failed"))

    def test_other_errors_are_not_retried(self):
        (code, r), calls = ask((429, {"error": {"code": "rate_limit_exceeded"}}))
        self.assertEqual(len(calls), 1)
        self.assertEqual(r["provider_error"], "http 429")


if __name__ == "__main__":
    unittest.main()
