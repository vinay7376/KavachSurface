"""Pluggable AI/LLM Reasoning Adapter with Strict Pydantic Schema Validation.

Supports:
- 'none' (deterministic hybrid fallback — no external LLM invoked)
- 'openai' (ChatGPT API)
- 'gemini' (Google Gemini API)
- 'bedrock' (Amazon Bedrock On-Demand)

Never hardcodes secrets, strips markdown JSON fences safely, validates schemas with
Pydantic, and accurately reports whether an external LLM response was actually applied.
"""

import json
import re
from typing import Any, Dict, Optional, Tuple, Type, TypeVar

import httpx
from pydantic import BaseModel, Field, ValidationError

from ..config import get_llm_settings, get_llm_timeout
from ..models import ApplicabilityState, EnvironmentClass

TModel = TypeVar("TModel", bound=BaseModel)


class LlmCveReviewSchema(BaseModel):
    state: ApplicabilityState
    confidence: float = Field(ge=0.1, le=0.98)
    rationale: str = Field(min_length=4, max_length=600)


class LlmAttributionSchema(BaseModel):
    belongs_to_org: bool
    confidence_delta: float = Field(ge=-0.1, le=0.1)
    reason: str = Field(min_length=2, max_length=400)


class LlmEnvSchema(BaseModel):
    environment: EnvironmentClass
    confidence: float = Field(ge=0.5, le=0.99)


class LlmPathExplanationSchema(BaseModel):
    explanation: str = Field(min_length=5, max_length=600)


def _strip_json_fences(raw_text: str) -> str:
    txt = (raw_text or "").strip()
    m = re.match(r"^```(?:json)?\s*(.*?)\s*```$", txt, re.DOTALL | re.IGNORECASE)
    return m.group(1).strip() if m else txt


def call_llm_json(system_prompt: str, user_payload: Dict[str, Any], use_llm: bool = True) -> Optional[Dict[str, Any]]:
    """Invoke configured LLM provider and return raw dict, or None on disabled/error."""
    if not use_llm:
        return None

    cfg = get_llm_settings()
    provider = cfg["provider"]
    if provider == "none":
        return None

    timeout = get_llm_timeout()
    prompt_text = json.dumps(user_payload, indent=2)

    if provider == "openai" and cfg["openai_key"]:
        try:
            model = cfg["model"] or "gpt-4o-mini"
            resp = httpx.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {cfg['openai_key']}", "Content-Type": "application/json"},
                json={
                    "model": model,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": prompt_text},
                    ],
                    "temperature": 0.1,
                },
                timeout=timeout,
            )
            if resp.status_code == 200:
                content = resp.json()["choices"][0]["message"]["content"]
                parsed = json.loads(_strip_json_fences(content))
                return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None

    if provider == "gemini" and cfg["gemini_key"]:
        try:
            model = cfg["model"] or "gemini-2.0-flash"
            resp = httpx.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                params={"key": cfg["gemini_key"]},
                json={
                    "contents": [{"parts": [{"text": f"{system_prompt}\n\nReturn valid JSON only.\n\n{prompt_text}"}]}],
                    "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
                },
                timeout=timeout,
            )
            if resp.status_code == 200:
                text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                parsed = json.loads(_strip_json_fences(text))
                return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None

    if provider == "bedrock":
        try:
            import boto3

            client = boto3.client("bedrock-runtime", region_name=cfg["aws_region"])
            model_id = cfg["model"] or "anthropic.claude-3-5-sonnet-20240620-v1:0"
            body = json.dumps(
                {
                    "anthropic_version": "bedrock-2023-05-31",
                    "max_tokens": 512,
                    "temperature": 0.1,
                    "system": system_prompt,
                    "messages": [{"role": "user", "content": prompt_text}],
                }
            )
            res = client.invoke_model(modelId=model_id, body=body)
            parsed_body = json.loads(res["body"].read().decode("utf-8"))
            text = parsed_body["content"][0]["text"]
            parsed = json.loads(_strip_json_fences(text))
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None

    return None


def call_llm_validated(
    system_prompt: str,
    user_payload: Dict[str, Any],
    schema_cls: Type[TModel],
    use_llm: bool = True,
) -> Tuple[Optional[TModel], bool]:
    """Invoke LLM and strictly validate response against Pydantic schema.

    Returns (validated_model, ai_was_actually_invoked_and_valid).
    """
    raw = call_llm_json(system_prompt, user_payload, use_llm=use_llm)
    if not raw:
        return None, False
    try:
        return schema_cls.model_validate(raw), True
    except ValidationError:
        return None, False
