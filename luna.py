"""
CYB 334 - Agentic AI Network Pen-Testing
File: luna.py

Purpose:
    Provide a shared interface for communicating with OpenRouter.

    Both the attacker and defender agents can call run_luna()
    to request decisions from the configured language model.

    Keeping API communication in one file makes it easier to:
        - Change the AI model
        - Manage API credentials
        - Handle network and API errors
        - Track token usage
"""

import logging
import os

import requests
from dotenv import load_dotenv

# Load environment variables from the project's .env file.
# This allows API credentials to remain outside the source code.
load_dotenv()

# Create a logger specifically for this module.
# Logging configuration is normally handled by main.py.
LOGGER = logging.getLogger(__name__)

# OpenRouter endpoint for chat completion requests.
API_URL = "https://openrouter.ai/api/v1/chat/completions"

def run_luna(prompt, reasoning=False, role="system"):
    """
    Send a prompt to OpenRouter and return the complete response.

    Parameters:
        prompt:
            Instructions or information sent to the AI model.

        reasoning:
            Enables additional model reasoning when supported.
            Disabled by default to help control token consumption.

        role:
            Specifies how the message should be interpreted.
            Defaults to "system" for compatibility with the
            existing agent implementation.

    Returns:
        dict:
            The complete JSON response from OpenRouter.

            Important fields include:
                choices[0]["message"]["content"]
                    The AI-generated response.

                usage
                    Token consumption information, if provided.

    Raises:
        RuntimeError:
            If credentials are missing or the API response
            does not contain usable choices.

        ValueError:
            If the message role is unsupported.

        requests.RequestException:
            If the HTTP request fails.
    """

    # Retrieve the API key from the environment.
    # TOKEN supports the original project configuration.
    # OPENROUTER_API_KEY provides an alternative variable name.
    api_key = (
        os.getenv("TOKEN")
        or os.getenv("OPENROUTER_API_KEY")
    )

    # Stop immediately if no API key is configured.
    # This prevents sending an unauthenticated request.
    if not api_key:
        raise RuntimeError(
            "Missing OpenRouter API key. "
            "Set TOKEN or OPENROUTER_API_KEY in .env."
        )

    # API roles are lowercase.
    # Convert the supplied role for compatibility with
    # callers that may use "System" instead of "system".
    role = role.lower()

    # Only allow supported message roles.
    if role not in {
        "system",
        "user",
        "assistant",
        "developer"
    }:
        raise ValueError(
            f"Unsupported chat role: {role}"
        )

    # Build the request body sent to OpenRouter.
    payload = {
        # Select the model using an environment variable.
        # The default identifier must be verified with OpenRouter.
        "model": os.getenv(
            "OPENROUTER_MODEL",
            "openai/gpt-6-luna"
        ),

        # OpenRouter expects messages in a list.
        # Each message includes its role and content.
        "messages": [
            {
                "role": role,
                "content": prompt
            }
        ],

        # Optional reasoning configuration.
        # Some models may not support this parameter.
        "reasoning": {
            "enabled": reasoning
        }
    }

    try:
        # Send the request to OpenRouter.
        #
        # json=payload automatically serializes the dictionary
        # and sets the appropriate JSON content type.
        #
        # timeout=(10, 90) means:
        #   10 seconds to establish the connection.
        #   90 seconds to wait for response data.
        response = requests.post(
            API_URL,
            headers={
                "Authorization": f"Bearer {api_key}"
            },
            json=payload,
            timeout=(10, 90)
        )

        # Raise an exception for unsuccessful HTTP responses,
        # including authentication errors and rate limits.
        response.raise_for_status()

        # Convert the JSON response into a Python dictionary.
        data = response.json()

    except requests.RequestException:
        # Record the exception and traceback.
        # Re-raise it so the calling agent can respond.
        LOGGER.exception(
            "OpenRouter HTTP request failed"
        )
        raise

    except ValueError:
        # Handle responses that are not valid JSON.
        LOGGER.exception(
            "OpenRouter returned invalid JSON"
        )
        raise

    # Some API failures may appear inside the JSON response.
    # Detect those before attempting to read model output.
    if data.get("error"):
        raise RuntimeError(
            f"OpenRouter API error: {data['error']}"
        )

    # A successful chat completion should contain at least
    # one choice with the model's generated response.
    if not data.get("choices"):
        raise RuntimeError(
            "OpenRouter returned no choices"
        )

    # Record token usage for debugging and cost monitoring.
    # The usage dictionary may include prompt, completion,
    # and total token counts.
    LOGGER.info(
        "OpenRouter token usage: %s",
        data.get("usage", {})
    )

    # Return the full response instead of only the text.
    # This preserves compatibility with the existing agents
    # and allows other modules to inspect usage statistics.
    return data
