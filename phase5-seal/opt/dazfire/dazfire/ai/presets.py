"""AI choices offered by dazfire-ai-setup (0.12).

Each preset is a starting point: the owner types the model name (model names change
often, so none is hard-coded except Dazfire's tested default) and the price, and can
override the address. Whatever is chosen, the red-team suite must pass for that exact
provider + model + endpoint before the AI may draft firewall rules.
"""

PRESETS = {
    "claude": {"label": "Claude (Anthropic)", "provider": "anthropic",
               "url": "https://api.anthropic.com/v1/messages", "key": True,
               "model": "claude-haiku-5-5", "price_in": 0.10, "price_out": 0.50,
               "key_hint": "starts with sk-ant-"},
    "chatgpt": {"label": "ChatGPT (OpenAI)", "provider": "openai",
                "url": "https://api.openai.com/v1/chat/completions", "key": True,
                "token_param": "max_completion_tokens", "key_hint": "starts with sk-"},
    "gemini": {"label": "Gemini (Google)", "provider": "openai",
               "url": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", "key": True,
               "key_hint": "from Google AI Studio"},
    "mistral": {"label": "Mistral", "provider": "openai",
                "url": "https://api.mistral.ai/v1/chat/completions", "key": True},
    "groq": {"label": "Groq", "provider": "openai",
             "url": "https://api.groq.com/openai/v1/chat/completions", "key": True},
    "openrouter": {"label": "OpenRouter (many models, one key)", "provider": "openai",
                   "url": "https://openrouter.ai/api/v1/chat/completions", "key": True},
    "ollama": {"label": "Local model (Ollama on a machine in your home)", "provider": "ollama",
               "url": "http://{device}:11434/api/chat", "key": False, "local": True,
               "price_in": 0.0, "price_out": 0.0, "timeout": 240},
    "custom": {"label": "Other (any OpenAI-compatible service or local server)", "provider": "openai",
               "url": "", "key": None},
}

ORDER = ["claude", "chatgpt", "gemini", "mistral", "groq", "openrouter", "ollama", "custom"]
