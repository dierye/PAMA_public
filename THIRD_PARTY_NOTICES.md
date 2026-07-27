# Third-party notices

## SecLLMHolmes

PAMA incorporates and modifies portions of
[ai4cloudops/SecLLMHolmes](https://github.com/ai4cloudops/SecLLMHolmes),
a framework for evaluating the vulnerability-detection and reasoning
capabilities of large language models.

The upstream revision reviewed for this notice is
[`9421928845d1f1f907946d7a70a6a57d62a163d8`](https://github.com/ai4cloudops/SecLLMHolmes/tree/9421928845d1f1f907946d7a70a6a57d62a163d8).
SecLLMHolmes is distributed under the GNU General Public License,
Version 3.

The following PAMA files contain code adapted from SecLLMHolmes:

- `rcc4llm/adapter.py`
- `rcc4llm/adapters/openai_adapter.py`
- `rcc4llm/constants.py`
- `rcc4llm/experiments.py`
- `rcc4llm/helper_functions.py`
- `rcc4llm/prompt_templates.py`
- `src/prompt_templates.py`

PAMA modifications include package restructuring, import changes, additional
prompt and experiment behavior, configurable model endpoints, timeout and
error handling, and integration with PAMA's detector-evaluation workflow.
These are modified versions and are not endorsed by the SecLLMHolmes
authors.

We thank the SecLLMHolmes authors and contributors for making their research
framework and implementation publicly available.

The complete GPL-3.0 license text is included in [`LICENSE`](LICENSE).
