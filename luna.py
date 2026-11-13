import requests, json, dotenv, os

# Securely load our token for open router.
dotenv.load_dotenv()
API_KEY = os.getenv("TOKEN")

# Simple function callable in other files for poking OpenRouter.
# Code adapted from the example they gave me on the site.
def run_luna(prompt, reasoning=False, role="System"):
    response = requests.post(
    url="https://openrouter.ai/api/v1/chat/completions",
    headers={
        # Our token
        "Authorization": f"Bearer {API_KEY}",
        "Content-Type": "application/json",
    },
    data=json.dumps({
        "model": "openai/gpt-6-luna",
        "messages": [
            {
            # Role provides extra context for the model and helps guide responses.
            "role": role,
            "content": prompt
            }
        ],
        # Reasoning tells the model to take a little longer to "think" about
        # requests. It's generally smarter but uses tokens faster, so it's off
        # by default for now.
        "reasoning": {"enabled": reasoning}
    })
    )

    # Responses are returning in the form of a json. Important fields are as follows:
    # ["choices"][0] : possible responses, usually only one so just do [0].
    # ["choices"][0]["message"]["content"] : the actual text response we want.
    # ["choices"][0]["message"]["reasoning_details"] : less important but could be useful.
    # ["usage"] : a nested dict which has info about the tokens used. Could be useful for logging?
    return response.json()