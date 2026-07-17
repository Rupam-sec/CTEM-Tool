#!/usr/bin/env python3
"""
ai/gemini_client.py

Production Gemini Client for CTEM.

Features
--------
✓ Conversation memory
✓ Retry support
✓ JSON planning
✓ Executive report generation
✓ Technical analysis
✓ Long context support
✓ Tool reasoning
"""

from __future__ import annotations

import json
import logging
import time
import traceback
from typing import List, Dict

from config import GEMINI_API_KEY, GEMINI_MODEL

logger = logging.getLogger(__name__)

try:
    from google import genai

    GENAI_AVAILABLE = True

except ImportError:

    GENAI_AVAILABLE = False


SYSTEM_PROMPT = """
You are CTEM-AI.

You are a senior penetration tester.

Your responsibilities are:

- Think before acting.
- Decide the best next tool.
- Never hallucinate scan results.
- Base every decision on evidence.
- Explain your reasoning.
- Prioritize critical risk.
- Produce professional security reports.
- Return JSON whenever requested.
"""


class GeminiClient:

    def __init__(
        self,
        api_key=GEMINI_API_KEY,
        model=GEMINI_MODEL,
        retries=3,
    ):

        self.api_key = api_key
        self.model = model
        self.retries = retries

        self.client = None

        self.history: List[Dict] = []

    ############################################################

    @property
    def available(self):

        return GENAI_AVAILABLE and bool(self.api_key)

    ############################################################

    def connect(self):

        if self.client is None:

            self.client = genai.Client(
                api_key=self.api_key
            )

        return self.client

    ############################################################

    def reset_memory(self):

        self.history.clear()

    ############################################################

    def remember(
        self,
        role,
        content,
    ):

        self.history.append(
            {
                "role": role,
                "content": content,
            }
        )

    ############################################################

    def conversation_text(self):

        text = SYSTEM_PROMPT

        text += "\n\n"

        for item in self.history:

            text += f"{item['role']}:\n"

            text += item["content"]

            text += "\n\n"

        return text

    ############################################################

    def ask(
        self,
        prompt,
        remember=True,
    ):

        if not self.available:

            return ""

        self.connect()

        if remember:

            self.remember(
                "User",
                prompt,
            )

        final_prompt = self.conversation_text()

        final_prompt += f"\nUser:\n{prompt}\n"

        for attempt in range(self.retries):

            try:

                response = self.client.models.generate_content(

                    model=self.model,

                    contents=final_prompt,

                )

                text = response.text.strip()

                if remember:

                    self.remember(
                        "Assistant",
                        text,
                    )

                return text

            except Exception:

                traceback.print_exc()

                time.sleep(2)

        return ""

    ############################################################

    def ask_json(
        self,
        prompt,
    ):

        text = self.ask(

            prompt
            + "\n\nReturn ONLY valid JSON.",

            remember=False,
        )

        try:

            return json.loads(text)

        except Exception:

            logger.warning(
                "Gemini returned invalid JSON."
            )

            return {}

    ############################################################

    def plan(
        self,
        state,
    ):

        prompt = f"""
Current CTEM State

{json.dumps(state, indent=2)}

Choose ONE next tool.

Allowed tools

subdomain_enum

naabu

nmap

httpx

nuclei

gvm

done

Return ONLY JSON.

Example

{{
 "tool":"httpx",
 "reason":"Need HTTP service discovery",
 "arguments":{{}}
}}
"""

        return self.ask_json(prompt)

    ############################################################

    def executive_summary(
        self,
        snapshot,
    ):

        prompt = f"""
Write an executive summary.

Audience:

CEO

CISO

Board Members

Snapshot

{json.dumps(snapshot, indent=2)}
"""

        return self.ask(prompt)

    ############################################################

    def technical_summary(
        self,
        snapshot,
    ):

        prompt = f"""
Write a technical penetration testing summary.

Include

Assets

Ports

Services

Findings

CVEs

Risk

Recommendations

Snapshot

{json.dumps(snapshot, indent=2)}
"""

        return self.ask(prompt)


############################################################

if __name__ == "__main__":

    logging.basicConfig(level=logging.INFO)

    ai = GeminiClient()

    print(

        ai.ask(

            "Explain Continuous Threat Exposure Management in one paragraph."

        )

    )