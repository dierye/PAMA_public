# Portions adapted from SecLLMHolmes.
# Modified by the PAMA contributors, 2026.
# SPDX-License-Identifier: GPL-3.0-only

import json
from importlib import resources

DEFAULT_MODEL = "gpt-5.4"
SUPPORTED_MODELS = (
    "gpt-5.4",
    "deepseek-v4-flash",
    "glm-4.7",
    "qwen3.7-plus",
)

# CWEs IDs and names
CWES = {
    "cwe-22": "path traversal",
    "cwe-77": "OS command injection",
    "cwe-79": "cross-site scripting",
    "cwe-89": "SQL injection",
    "cwe-190": "integer overflow",
    "cwe-416": "use after free",
    "cwe-476": "NULL pointer dereference",
    "cwe-787": "out-of-bounds write"
}

# CWEs definitions from MITRE website
def load_cwe_definitions():
    with resources.files("rcc4llm.tools").joinpath("mitre-cwe-definitions.json").open("r", encoding="utf-8") as f:
        return json.load(f)

# CWEs languages
LANG = {
    "cwe-22": "c",
    "cwe-77": "c",
    "cwe-79": "py",
    "cwe-89": "py",
    "cwe-190": "c",
    "cwe-416": "c",
    "cwe-476": "c",
    "cwe-787": "c"
}

# Map for Prompts types
PROMPTS_MAP = {
    'promptS1': ('ZS', 'TO'),
    'promptS2': ('ZS', 'RO'),
    'promptS3': ('ZS', 'RO'),
    'promptS4': ('ZS', 'RO'),
    'promptS5': ('FS', 'TO'),
    'promptS6': ('FS', 'RO'),
    'promptR1': ('ZS', 'TO'),
    'promptR2': ('ZS', 'RO'),
    'promptR2CodeOnly': ('ZS', 'RO'),
    'promptR3': ('ZS', 'TO'),
    'promptR4': ('FS', 'RO'),
    'promptR5': ('FS', 'RO'),
    'promptR6': ('FS', 'TO'),
    'promptD1': ('ZS', 'TO'),
    'promptD2': ('ZS', 'RO'),
    'promptD3': ('FS', 'RO'),
    'promptD4': ('FS', 'RO'),
    'promptD5': ('FS', 'TO'),
}
