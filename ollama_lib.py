"""Optional local Ollama client for standalone experiments."""
import requests


class OllamaClient:
    def __init__(self, base_url="http://127.0.0.1:11434"):
        self.base_url = base_url.rstrip("/")

    def chat(self, model, messages, tools=None):
        payload = {"model": model, "messages": messages}
        if tools:
            payload["tools"] = tools
        response = requests.post(f"{self.base_url}/v1/chat/completions", json=payload,
                                 timeout=(4, 25), allow_redirects=False)
        response.raise_for_status()
        return response.json()

    def generate(self, prompt, model="llama3.2"):
        response = requests.post(f"{self.base_url}/api/generate",
                                 json={"model": model, "prompt": prompt, "stream": False},
                                 timeout=(4, 25), allow_redirects=False)
        response.raise_for_status()
        return response.json().get("response", "")
