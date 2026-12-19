import json
import os
import unittest
from unittest.mock import patch

import httpx
from explanation_provider import explain


class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def run_case(self, replies, live=True, **settings):
        seen = []
        def respond(request):
            name = "QWEN" if request.url.host.endswith(".qwencloudapi.com") else "NOSANA"
            seen.append(name.lower())
            self.assertEqual(request.headers["Authorization"], "Bearer dummy-" + name)
            self.assertEqual(json.loads(request.content)["model"],
                             "qwen-flash" if name == "QWEN" else "demo")
            value = replies[len(seen) - 1]
            if value == "timeout":
                raise httpx.ReadTimeout("timeout")
            if isinstance(value, int):
                return httpx.Response(value, text="private error")
            return httpx.Response(200, json={"choices":[{"message":{"content":value}}]})
        env = dict(QWEN_API_KEY="dummy-QWEN", NOSANA_API_KEY="dummy-NOSANA",
                   NOSANA_MODEL="demo")
        env.update(settings)
        with patch.dict(os.environ, env, clear=True):
            result = await explain([], lambda s: s if s == "approved" else None,
                                   live=live, transport=httpx.MockTransport(respond))
        self.assertEqual(seen, [p for p,v in result[2].items()
                                if v not in ("unavailable","check_endpoint")])
        return result

    async def test_primary(self):
        self.assertEqual(await self.run_case(["approved"]), ("approved","qwen",{"qwen":"live"}))

    async def test_failover(self):
        for value in [401,429,503,"timeout","unsupported"]:
            result = await self.run_case([value,"approved"])
            self.assertEqual(result[1], "nosana")
            self.assertNotEqual(result[2]["qwen"], "live")

    async def test_no_live(self):
        self.assertEqual(await self.run_case([],False), (None,"template",{}))

    async def test_local(self):
        self.assertEqual((await self.run_case([403,503]))[:2], (None,"template"))

    async def test_missing_key(self):
        self.assertEqual((await self.run_case(["approved"],QWEN_API_KEY=""))[1],"nosana")

    async def test_untrusted_url(self):
        result = await self.run_case(["approved"],QWEN_BASE_URL="https://example.org")
        self.assertEqual(result[2]["qwen"],"check_endpoint")
