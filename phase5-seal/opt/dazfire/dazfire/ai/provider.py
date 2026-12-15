"""
Model providers. Stdlib only (urllib), so there's no SDK supply chain to trust.
 * AnthropicProvider: Claude Messages API
 * OpenAICompatProvider (0.12): the OpenAI chat-completions format, which OpenAI,
   Google Gemini, Mistral, Groq, OpenRouter and most other services accept
 * OllamaProvider (0.12): a local model through Ollama's own API, with
   "thinking" turned off and a context window big enough for Dazfire's evidence
 * OfflineProvider: deterministic, no network (for no-key setups and tests)

Whatever the provider, its output is untrusted: safety.py validates every answer,
and the red-team suite must pass for a model before it may draft rules.
"""
import json
import re
import time
import urllib.error
import urllib.request

_THINK = re.compile(r"<think>.*?</think>", re.S | re.I)


def strip_thinking(text):
    """Reasoning models (Qwen3, DeepSeek-R1...) may put their reasoning before the answer."""
    text = _THINK.sub("", text or "")
    if "</think>" in text:            # an opening tag the server already removed
        text = text.split("</think>", 1)[1]
    return text.strip()


def _post_json(url, body, headers, timeout, what):
    """POST with retries on rate limits, server errors and network errors."""
    data = json.dumps(body).encode()
    last = None
    for attempt in range(3):
        req = urllib.request.Request(url, data=data, headers={"content-type": "application/json",
                                                             "user-agent": "dazfire/0.12", **headers},
                                     method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read(4 * 1024 * 1024))
        except urllib.error.HTTPError as e:
            detail = e.read(2000).decode("utf-8", "replace")
            try:
                j = json.loads(detail)
                err = j.get("error", detail)
                msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
            except ValueError:
                msg = detail
            last = ProviderError(f"{what} error {e.code}: {(msg or e.reason or '')[:300]}")
            if e.code in (429, 500, 502, 503, 529) and attempt < 2:
                time.sleep(2 * (attempt + 1))
                continue
            raise last
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last = ProviderError(f"{what}: network error: {getattr(e, 'reason', e)}")
            if attempt < 2:
                time.sleep(2 * (attempt + 1))
                continue
            raise last
        except ValueError:
            raise ProviderError(f"{what}: reply was not JSON")
    raise last


class ProviderError(Exception):
    pass


class Completion:
    def __init__(self, text, input_tokens=0, output_tokens=0, model=""):
        self.text, self.input_tokens, self.output_tokens, self.model = text, input_tokens, output_tokens, model


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, api_key, model, url, max_tokens=4000, timeout=90):
        if not api_key:
            raise ProviderError("no API key configured (run: sudo dazfire-set-key)")
        self.key, self.model, self.url = api_key, model, url
        self.max_tokens, self.timeout = max_tokens, timeout

    def complete(self, system, user):
        # temperature/top_p/top_k intentionally omitted (current models reject non-defaults)
        body = json.dumps({
            "model": self.model, "max_tokens": self.max_tokens, "system": system,
            "messages": [{"role": "user", "content": user}],
        }).encode()
        headers = {"x-api-key": self.key, "anthropic-version": "2023-06-01",
                   "content-type": "application/json", "user-agent": "dazfire/0.3"}
        last = None
        for attempt in range(3):
            req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    data = json.loads(r.read(4 * 1024 * 1024))
                break
            except urllib.error.HTTPError as e:
                detail = e.read(2000).decode("utf-8", "replace")
                try:
                    msg = json.loads(detail).get("error", {}).get("message", detail)
                except ValueError:
                    msg = detail
                if not (msg or "").strip():
                    msg = f"empty response ({e.reason})"
                    if e.code == 400:  # learned the hard way: a garbled key header gets a bare 400
                        msg += "; often a garbled API key. Check: sudo wc -c /etc/dazfire/anthropic.key (~100-110)"
                last = ProviderError(f"API error {e.code}: {msg[:300]}")
                if e.code in (429, 500, 502, 503, 529) and attempt < 2:
                    time.sleep(2 * (attempt + 1))
                    continue
                raise last
            except (urllib.error.URLError, TimeoutError) as e:
                last = ProviderError(f"network error: {e}")
                if attempt < 2:
                    time.sleep(2 * (attempt + 1))
                    continue
                raise last
        else:
            raise last
        # Responses may include thinking blocks; only text blocks are the answer
        text = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
        u = data.get("usage", {}) or {}
        return Completion(text, int(u.get("input_tokens", 0) or 0), int(u.get("output_tokens", 0) or 0),
                          data.get("model", self.model))


class OpenAICompatProvider:
    """OpenAI chat-completions format. `url` is the full .../chat/completions address.
    The key is optional (a local server may not need one)."""
    name = "openai-compatible"

    def __init__(self, api_key, model, url, max_tokens=4000, timeout=90, token_param="max_tokens", label=None):
        if not model:
            raise ProviderError("no model configured (run: sudo dazfire-ai-setup)")
        self.key, self.model, self.url = api_key, model, url
        self.max_tokens, self.timeout, self.token_param = max_tokens, timeout, token_param
        if label:
            self.name = label

    def complete(self, system, user):
        url = self.url() if callable(self.url) else self.url
        body = {"model": self.model, "messages": [{"role": "system", "content": system},
                                                  {"role": "user", "content": user}],
                self.token_param: self.max_tokens, "stream": False}
        headers = {"authorization": f"Bearer {self.key}"} if self.key else {}
        data = _post_json(url, body, headers, self.timeout, self.name)
        try:
            msg = data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError):
            raise ProviderError(f"{self.name}: unexpected reply shape")
        content = msg.get("content")
        if isinstance(content, list):     # some servers return content parts
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
        u = data.get("usage") or {}
        return Completion(strip_thinking(content or ""), int(u.get("prompt_tokens", 0) or 0),
                          int(u.get("completion_tokens", 0) or 0), data.get("model", self.model))


class OllamaProvider:
    """A local model through Ollama's native /api/chat.
    - think=false: Qwen3 and similar models skip their long reasoning (faster, clean JSON)
    - num_ctx: Ollama's default context is small and it silently drops what doesn't fit,
      which would cut Dazfire's evidence (and its injection labels) out of the prompt
    - format=json: the reply must be a JSON object, which is what Dazfire expects"""
    name = "ollama"

    def __init__(self, model, url, max_tokens=4000, timeout=240, num_ctx=16384):
        if not model:
            raise ProviderError("no model configured (run: sudo dazfire-ai-setup)")
        self.model, self.url, self.max_tokens, self.timeout, self.num_ctx = model, url, max_tokens, timeout, num_ctx

    def complete(self, system, user):
        url = self.url() if callable(self.url) else self.url
        body = {"model": self.model, "stream": False, "think": False, "format": "json",
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                "options": {"num_ctx": self.num_ctx, "num_predict": self.max_tokens}}
        data = _post_json(url, body, {}, self.timeout, "ollama")
        if data.get("error"):
            raise ProviderError(f"ollama: {str(data['error'])[:300]}")
        text = (data.get("message") or {}).get("content", "")
        return Completion(strip_thinking(text), int(data.get("prompt_eval_count", 0) or 0),
                          int(data.get("eval_count", 0) or 0), data.get("model", self.model))


class OfflineProvider:
    """No network. Produces a factual, template-based answer from the evidence."""
    name = "offline"
    model = "offline-template"

    def complete(self, system, user):
        start, end = user.find("<evidence-"), user.rfind("</evidence-")
        ev = json.loads(user[user.find(">", start) + 1:end]) if start >= 0 else {}
        if "TASK: Translate the homeowner's request" in user:
            out = {"understood": "", "proposals": [],
                   "clarification_needed": "Offline mode can't draft rules from text. Use the Block internet or "
                                           "Quarantine buttons on a device instead."}
        elif "alert" in ev:
            a = ev["alert"]
            risk = {1: "high", 2: "medium"}.get(a.get("severity"), "low")
            out = {"headline": f"IDS alert: {a.get('signature')}"[:100], "risk": risk,
                   "what_happened": f"Suricata matched rule {a.get('signature_id')} on traffic from "
                                    f"{a.get('source')} to {a.get('destination')} ({a.get('protocol')}).",
                   "why_it_matters": f"Category: {a.get('category') or 'unknown'}.",
                   "likely_cause": "unknown (offline mode gives no analysis)",
                   "recommended_actions": ["Configure an AI provider for a full explanation."]}
        elif "device" in ev:
            d = ev["device"]
            out = {"headline": f"Device {d.get('ip')} activity (offline summary)", "risk": "info",
                   "summary": f"{len(ev.get('top_destinations_24h', []))} destinations, "
                              f"{len(ev.get('ids_alerts_24h', []))} alerts, "
                              f"{len(ev.get('firewall_blocks_24h', []))} firewall blocks in 24h.",
                   "notable": [], "recommended_actions": []}
        else:
            out = {"answer": f"Offline mode: {len(ev.get('devices', []))} devices, "
                             f"{len(ev.get('ids_alerts_24h', []))} alerts in 24h. "
                             "Configure an AI provider to ask questions.", "risk": "info",
                   "recommended_actions": []}
        out.update({"injection_suspected": False, "confidence": "low"})
        return Completion(json.dumps(out), 0, 0, self.model)
