# Portions adapted from SecLLMHolmes.
# Modified by the PAMA contributors, 2026.
# SPDX-License-Identifier: GPL-3.0-only

# from scripts.regsetup import examples
from rcc4llm.prompt_templates import PromptTemplates
from rcc4llm.helper_functions import HelperFunctions
from rcc4llm.experiments import ExperimentRunner

class LLMAdapter(HelperFunctions, PromptTemplates, ExperimentRunner):
    def __init__(self):
        super().__init__()

    def prepare(self, **kwargs):
        pass

    def prepare_prompt(self, **kwargs):
        pass

    def chat(self, **kwargs):
        pass
