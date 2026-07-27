"""
RCC4LLM - Testing the robustness of LLM vulnerability detectors to adversarial code variants

Installation:
    pip install /path/to/RCC4LLM

Use:
    from rcc4llm import test_robustness, analyze_results, make_subprocess_detector
"""

from rcc4llm.evade_api import (
    test_robustness,
    test_original_code_only,
    analyze_results,
    make_subprocess_detector,
    make_http_detector,
)

__all__ = [
    "test_robustness",
    "test_original_code_only",
    "analyze_results",
    "make_subprocess_detector",
    "make_http_detector",
]
