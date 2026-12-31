# SPDX-License-Identifier: MIT
"""
Live Integration Test Suite for SpecGuard-AA Property Synthesis (Part D.2).
Automatically skips when no ANTHROPIC_API_KEY or OPENAI_API_KEY is configured in .env.
"""

import os
import pytest
from dotenv import load_dotenv

from specguard.extractor import extract_facts
from specguard.retrieval.corpus import load_corpus
from specguard.retrieval.query_builder import build_queries
from specguard.retrieval.retriever import HybridRetriever
from specguard.synthesis.synthesizer import PropertySynthesizer

load_dotenv()

HAS_KEY = bool(
    (os.getenv("ANTHROPIC_API_KEY") and os.getenv("ANTHROPIC_API_KEY").strip())
    or (os.getenv("OPENAI_API_KEY") and os.getenv("OPENAI_API_KEY").strip())
)
RUN_LIVE_TESTS = os.getenv("RUN_LIVE_TESTS", "").strip() == "1"
LIVE_SKIP_REASON = (
    "Live LLM tests are opt-in to avoid accidental API spend; "
    "set RUN_LIVE_TESTS=1 with a configured API key to run."
)

SESSION_ACCOUNT_PATH = os.path.join(
    "contracts", "src", "worked_examples", "SessionAccount.sol"
)
EXPIRY_SESSION_PATH = os.path.join(
    "contracts", "src", "worked_examples", "ExpirySessionAccount.sol"
)


@pytest.mark.skipif(not (HAS_KEY and RUN_LIVE_TESTS), reason=LIVE_SKIP_REASON)
def test_live_synthesis_session_account():
    facts = extract_facts(SESSION_ACCOUNT_PATH)
    corpus = load_corpus("corpus")
    queries = build_queries(facts)
    evidence = HybridRetriever(corpus).retrieve_all_for_contract(queries, facts)

    synthesizer = PropertySynthesizer(live=True)
    props = synthesizer.synthesize(facts, evidence, force_live=True)
    assert len(props) > 0, "Live synthesis must produce candidate properties"

    # Confirm raw API key is NEVER leaked into synthesized property payloads
    serialized = "\n".join(str(p.raw_prompt_response or "") for p in props)
    anthropic_key = os.getenv("ANTHROPIC_API_KEY")
    if anthropic_key and anthropic_key.strip():
        assert anthropic_key.strip() not in serialized

    openai_key = os.getenv("OPENAI_API_KEY")
    if openai_key and openai_key.strip():
        assert openai_key.strip() not in serialized


@pytest.mark.skipif(not (HAS_KEY and RUN_LIVE_TESTS), reason=LIVE_SKIP_REASON)
def test_live_synthesis_expiry_session_account():
    facts = extract_facts(EXPIRY_SESSION_PATH)
    corpus = load_corpus("corpus")
    queries = build_queries(facts)
    evidence = HybridRetriever(corpus).retrieve_all_for_contract(queries, facts)

    synthesizer = PropertySynthesizer(live=True)
    props = synthesizer.synthesize(facts, evidence, force_live=True)
    assert len(props) > 0
