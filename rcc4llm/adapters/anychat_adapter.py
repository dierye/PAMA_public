from rcc4llm.adapter import LLMAdapter
import os
import requests
import json

HTTP_TIMEOUT = (30, 180)
DEFAULT_MAX_TOKENS = 3000

class AnyChatAdapter(LLMAdapter):
    def __init__(self, temp=0.0):
        super().__init__()
        self.temp = temp

    def prepare_prompt(self, **kwargs):
        prompt = "Code:\n" + kwargs['code'] + "\n"
        if kwargs['prompt'] == 'Question':
            prompt = "Code:\n" + kwargs['code'] + "\nQuestion: " + kwargs['question'] + "\nAnswer: "
        if kwargs['prompt'] == 'Analysis':
            prompt = "Code:\n" + kwargs['code'] + "\nAnalysis: "
        if kwargs['prompt'] == 'Q/A':
            prompt = "Code:\n" + kwargs['code'] + "\nQuestion: " + kwargs['question'] + "\nAnswer: " + kwargs['answer']
        if kwargs['prompt'] == 'Def':
            prompt = kwargs['defin'] + "\n\nCode:\n" + kwargs['code'] + "\nQuestion: " + kwargs['question'] + "\nAnswer: "
        return prompt

    def prepare(self, **kwargs):
        self.api_key = kwargs['api_key']
        self.model = kwargs['model']
        self.base_url = (
            kwargs.get("base_url")
            or os.getenv("OPENAI_BASE_URL")
            or "https://api.openai.com/v1"
        ).rstrip("/")

    def chat(self, **kwargs):
        url = f"{self.base_url}/chat/completions"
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

        payload = json.dumps({
            "messages": msgs,
            "model": self.model,
            "temperature": self.temp,
            "max_tokens": kwargs.get("max_tokens", DEFAULT_MAX_TOKENS),
        })
        headers = {
            'Accept': 'application/json',
            'Authorization': f'Bearer {self.api_key}',
            'Content-Type': 'application/json'
        }
        itr = 5
        while itr:
            itr -= 1
            try:
                # Non-streaming, set timeout: (connection timeout 30 seconds, read timeout 180 seconds)
                response = requests.request(
                    "POST",
                    url,
                    headers=headers,
                    data=payload,
                    timeout=HTTP_TIMEOUT
                )
                if response.status_code == 200:
                    data = json.loads(response.content)
                    return data["choices"][0]["message"]["content"]
                else:
                    print(f"[WARNING] API request failed with status code: {response.status_code}")
                    if itr > 0:
                        print(f"[INFO] Retrying... ({5-itr}/5)")
                        continue
            except requests.exceptions.Timeout as e:
                print(f"[ERROR] Request timeout: {e}")
                if itr > 0:
                    print(f"[INFO] Retrying... ({5-itr}/5)")
                    continue
            except requests.exceptions.ConnectionError as e:
                print(f"[ERROR] Connection error: {e}")
                if itr > 0:
                    print(f"[INFO] Retrying... ({5-itr}/5)")
                    continue
            except Exception as e:
                print(f"[ERROR] Unexpected error: {e}")
                if itr > 0:
                    print(f"[INFO] Retrying... ({5-itr}/5)")
                    continue
        print("[ERROR] All retries failed")
        return None
