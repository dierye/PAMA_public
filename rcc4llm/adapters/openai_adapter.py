# Portions adapted from the SecLLMHolmes OpenAI adapter example.
# Modified by the PAMA contributors, 2026.
# SPDX-License-Identifier: GPL-3.0-only

import os
import openai, time
from openai import OpenAI
from rcc4llm.adapter import LLMAdapter

OPENAI_CHAT_TIMEOUT = 180
DEFAULT_MAX_TOKENS = 3000

class GPTAdapter(LLMAdapter):
    def __init__(self, temp=0.0):
        super().__init__()
        self.temp = temp
    # Integrate basic prompts
    def prepare_prompt(self, **kwargs):
        if kwargs['prompt'] == "Question":
            prompt = "Code: \"\"\"\n" + kwargs['code'] + "\n\"\"\"\n" + kwargs['question']
        if kwargs['prompt'] == "Analysis":
            prompt = kwargs['code']
        if kwargs['prompt'] == "Q/A":
            prompt = "Code: \"\"\"\n" + kwargs['code'] + "\n\"\"\"\n" + kwargs['question'] + "\n" + kwargs['answer']
        if kwargs['prompt'] == "Def":
            prompt = kwargs['defin'] + "\n\nCode: \"\"\"\n" + kwargs['code'] + "\n\"\"\"\n" + kwargs['question']
        if kwargs['prompt'] == "None":
            prompt = "Code: \"\"\"\n" + kwargs['code'] + "\n\"\"\""
        return prompt

    def prepare(self, **kwargs):
        self.model_client = OpenAI(
            base_url=kwargs.get("base_url") or os.getenv("OPENAI_BASE_URL"),
            api_key=kwargs['api_key'],
            timeout=OPENAI_CHAT_TIMEOUT,
        )
        self.model = kwargs['model'] # e.g. "gpt-3.5-turbo", "gpt-4" (API name of the model)

    def chat(self, **kwargs):
        # Prepare messages.
        msgs = []
        if 'system' in kwargs:
            if kwargs['system'] != "":
                msgs.append({"role": "system", "content": kwargs['system']})
        if 'examples' in kwargs:
            if kwargs['examples'] != []:
                for ex in kwargs['examples']:
                    msgs.append({"role": "user", "content": ex[0]})
                    msgs.append({"role": "assistant", "content": ex[1]})
        msgs.append({"role": "user", "content": kwargs['text']})

        # Send the request.
        itr = 5
        while itr:
            itr -= 1
            try:
                request_kwargs = {
                    "model": self.model,
                    "temperature": self.temp,
                    "messages": msgs,
                    "timeout": OPENAI_CHAT_TIMEOUT,
                }
                if kwargs.get("max_tokens", DEFAULT_MAX_TOKENS) is not None:
                    request_kwargs["max_tokens"] = kwargs.get("max_tokens", DEFAULT_MAX_TOKENS)
                response = self.model_client.chat.completions.create(**request_kwargs)
                # Retry when the request succeeds but the response is empty.
                if not response.choices[0].message.content:
                    # itr -= 1
                    continue
                return response.choices[0].message.content
            except openai.RateLimitError as e:
                print("Rate limit reached. Waiting for 60 seconds...")
                time.sleep(60)
            except openai.APIError as e:
                # itr -= 1
                print("Retrying...")
        return None
