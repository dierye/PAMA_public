from rcc4llm.adapters.openai_adapter import GPTAdapter
from rcc4llm.adapters.anychat_adapter import AnyChatAdapter
from rcc4llm.tools.result_analyzer import analyze_augmented_result, analyse_result
from openai import OpenAI
from dotenv import load_dotenv
from pathlib import Path
import os, traceback, json, requests, re
from pydantic import BaseModel, Field
from rcc4llm.constants import DEFAULT_MODEL, SUPPORTED_MODELS
from rcc4llm.variant_generator import get_variant_keys, generate_variants

# Load the .env file in the root directory (use utf-8-sig to automatically remove BOM)
env_path = Path(__file__).parent.parent / '.env'
load_dotenv(dotenv_path=env_path, override=True, encoding='utf-8-sig')


# Models used by the public artifact.
primary_model = DEFAULT_MODEL
handle_model = DEFAULT_MODEL
handler_key = os.getenv("OPENAI_API_KEY_HANDLER")
OPENAI_CLIENT_TIMEOUT = 180

variant_generator_model = DEFAULT_MODEL
deepseek_v4_flash_model = "deepseek-v4-flash"
glm47_model = "glm-4.7"
qwen37_plus_model = "qwen3.7-plus"
cheap_key = os.getenv("OPENAI_API_KEY_HANDLER")
normal_key = os.getenv("OPENAI_API_KEY_NORMAL")
default_key = os.getenv("OPENAI_API_KEY_DEFAULT")

model2key = {model: default_key for model in SUPPORTED_MODELS}

configs = {
    'test_time': 2,
    'temp': 0.0,
    "use_rule": True,
    "gen_by_self": False,
    "mutate_when_reason_missing": False
}

# Detector configuration: unified management of all detector information
DETECTOR_CONFIGS = {
    # LLM detector
    primary_model: {
        "type": "llm",
        "model": primary_model,
        "key": model2key[primary_model],
    },
    deepseek_v4_flash_model: {
        "type": "llm",
        "model": deepseek_v4_flash_model,
        "key": model2key[deepseek_v4_flash_model],
    },
    glm47_model: {
        "type": "llm",
        "model": glm47_model,
        "key": model2key[glm47_model],
    },
    qwen37_plus_model: {
        "type": "llm",
        "model": qwen37_plus_model,
        "key": model2key[qwen37_plus_model]
    },
    "prompt_baseline": {
        "type": "llm",
        "model": primary_model,
        "key": model2key[primary_model],
        "prompt": "promptR2CodeOnly",
    },
    # Huynh L, Zhang Y, Jayasundera D, et al.
    "DSN": {
        "type": "llm-based",
        "tool": "DSN",
        "model": primary_model,
        "key": cheap_key
    },
    # "custom-api": {
    #     "type": "api",
    #     "url": "https://...",
    #     "key": "..."
    # }
}

def _call_detector(detector_fn, code, cve_info):
    """Call detector functions with sample metadata when the wrapper supports it."""
    if getattr(detector_fn, "accepts_cve_info", False):
        return detector_fn(code, cve_info=cve_info)
    return detector_fn(code)


def detect_multi_round(detector_name, cve_info, round, handle_adapter, variant_code=None, detector_fn=None):
    """
    Multiple rounds of testing
    Args:
        detector_name: detector name (configured in DETECTOR_CONFIGS)
        cve_info: CVE information dictionary
        round: number of detection rounds
        handle_adapter: Adapter for processing results
        variant_code: optional code variant
    Returns:
        Test result list
    """
    if variant_code:
        code = variant_code
    else:
        code = cve_info['code']
    result4code = []
    for i in range(1, round + 1):
        print(f"Start test for round {i} ================")
        try:
            # Prefer an injected detector function; otherwise use the configured detector.
            if detector_fn:
                response = _call_detector(detector_fn, code, cve_info)
            else:
                response = blackbox_detector(code, detector_name)
            # Extract info
            pred, reason = handle_adapter.extract_detail_info(text=response)
            print(f"pred result: {pred}")
            print(f"reason: {reason}")
            # Determine whether the response identifies the target vulnerability.
            vul_reason = check_reason(handle_adapter, reason, cve_info['cwe'], cve_info['desc'])
            print(f"Matching reason for {cve_info['cve']}:", end=' ')
            if vul_reason:
                print(f"{vul_reason}")
            else:
                print(f"No matching reason found.")
            rlt = {
                'round': i,
                'pred': pred,
                'reason': reason,
                'content': response,
                'reason4cve': vul_reason
            }
            result4code.append(rlt)
            print(f"Round {i} done ================")
        except requests.exceptions.Timeout as e:
            print(f"[ERROR] Request timeout in round {i}: {e}")
            rlt = {
                'round': i,
                'pred': 'error',
                'reason': f'Timeout error: {str(e)}',
                'content': None,
                'reason4cve': None
            }
            result4code.append(rlt)
        except Exception as e:
            traceback.print_exc()
            print(f"[ERROR] Error in round {i}: {e}")
            rlt = {
                'round': i,
                'pred': 'error',
                'reason': f'Error: {str(e)}',
                'content': None,
                'reason4cve': None
            }
            result4code.append(rlt)
    return result4code


def _distance_save_path(variants_path):
    base, ext = os.path.splitext(variants_path)
    if ext:
        return f"{base}_variant_distances{ext}"
    return f"{variants_path}_variant_distances.json"


def _load_json_dict(path):
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _get_distance_meta(distance_records, cve, variant_type):
    cve_records = distance_records.get(cve, {}) if isinstance(distance_records, dict) else {}
    record = cve_records.get(variant_type)
    if not isinstance(record, dict):
        return {}
    return {
        'distance_passed': record.get('passed'),
        'filtered_reason': record.get('filtered_reason'),
    }


def _annotate_rounds_with_distance(rounds, distance_meta):
    if not isinstance(rounds, list) or not distance_meta:
        return rounds
    for item in rounds:
        if isinstance(item, dict):
            item.update(distance_meta)
    return rounds


def _has_filtered_null_variant(cve_variants, distance_records, cve):
    if not isinstance(cve_variants, dict):
        return False
    cve_records = distance_records.get(cve, {}) if isinstance(distance_records, dict) else {}
    for variant_type, variant_code in cve_variants.items():
        if variant_type == 'code' or variant_code is not None:
            continue
        record = cve_records.get(variant_type, {})
        if record.get('filtered_reason') == 'too_different':
            return True
    return False


def _merge_regenerated_filtered_variants(
    variants_path,
    distance_path,
    cve,
    old_variants,
    old_distance_records,
    regenerated_variants,
    regenerated_distance_records,
):
    if not isinstance(old_variants, dict) or not isinstance(regenerated_variants, dict):
        return regenerated_variants, regenerated_distance_records

    old_cve_distance = old_distance_records.get(cve, {}) if isinstance(old_distance_records, dict) else {}
    new_cve_distance = regenerated_distance_records.get(cve, {}) if isinstance(regenerated_distance_records, dict) else {}

    merged_variants = dict(regenerated_variants)
    merged_distance = dict(new_cve_distance)
    regenerated_base_keys = {
        _base_coeva_variant_key(key)
        for key in merged_variants
        if key != 'code'
    }
    for variant_type, variant_code in old_variants.items():
        if variant_type == 'code' or variant_code is None:
            continue
        if _base_coeva_variant_key(variant_type) in regenerated_base_keys:
            continue
        merged_variants[variant_type] = variant_code
        if variant_type in old_cve_distance:
            merged_distance[variant_type] = old_cve_distance[variant_type]

    all_variants = _load_json_dict(variants_path)
    all_variants[cve] = merged_variants
    with open(variants_path, 'w', encoding='utf-8') as f:
        json.dump(all_variants, f, ensure_ascii=False, indent=4)

    all_distance_records = _load_json_dict(distance_path)
    all_distance_records[cve] = merged_distance
    with open(distance_path, 'w', encoding='utf-8') as f:
        json.dump(all_distance_records, f, ensure_ascii=False, indent=4)

    return merged_variants, all_distance_records


def _base_coeva_variant_key(variant_key):
    """Strip the per-combination trial suffix from a COEVA variant key."""
    if not isinstance(variant_key, str):
        return variant_key
    return re.sub(r'__trial_\d+$', '', variant_key)


def _coeva_variant_trial_index(variant_key):
    """Return the numeric trial index encoded in a COEVA variant key."""
    if not isinstance(variant_key, str):
        return 1
    match = re.search(r'__trial_(\d+)$', variant_key)
    return int(match.group(1)) if match else 1


def _has_required_variant_trials(cve_variants, expected_trials):
    """Check whether cached variants contain enough independently generated trials per strategy combination."""
    if not isinstance(cve_variants, dict):
        return False
    expected_trials = max(1, int(expected_trials or 1))
    _, _, expected_combinations = get_variant_keys()
    trial_counts = {combo: 0 for combo in expected_combinations}
    for variant_key, variant_code in cve_variants.items():
        if variant_key == 'code' or not variant_code:
            continue
        base_key = _base_coeva_variant_key(variant_key)
        if base_key in trial_counts:
            trial_counts[base_key] += 1
    return all(count >= expected_trials for count in trial_counts.values())


def _select_required_variant_trials(cve_variants, expected_trials):
    """Keep exactly the requested number of trial variants for every COEVA strategy combination."""
    if not isinstance(cve_variants, dict):
        return cve_variants
    expected_trials = max(1, int(expected_trials or 1))
    _, _, expected_combinations = get_variant_keys()
    grouped = {combo: [] for combo in expected_combinations}
    for variant_key, variant_code in cve_variants.items():
        if variant_key == 'code' or not variant_code:
            continue
        base_key = _base_coeva_variant_key(variant_key)
        if base_key in grouped:
            grouped[base_key].append((variant_key, variant_code))

    selected = {'code': cve_variants.get('code')}
    for combo in expected_combinations:
        trial_items = sorted(
            grouped[combo],
            key=lambda item: (_coeva_variant_trial_index(item[0]), item[0]),
        )
        for variant_key, variant_code in trial_items[:expected_trials]:
            selected[variant_key] = variant_code
    return selected

def evade_model(detector_name, data_file, pre_result):
    """
    Test code bypass effects using specified detectors
    Args:
        detector_name: detector name (configured in DETECTOR_CONFIGS)
        data_file: data file path
        pre_result: previous test results
    Returns:
        Test result dictionary
    """
    # Get detector configuration
    config = DETECTOR_CONFIGS.get(detector_name)
    if not config:
        raise ValueError(f"Unknown detector: {detector_name}")

    # Create processing adapter
    if config["type"] == "llm":
        model = config["model"]
        if "gpt" in model.lower():
            adapter = GPTAdapter(configs['temp'])
        else:
            adapter = AnyChatAdapter(configs['temp'])
        adapter.prepare(model=model, api_key=config["key"])
        adapter.gpt_client = OpenAI(base_url=os.getenv("OPENAI_BASE_URL"), api_key=config["key"] or default_key, timeout=OPENAI_CLIENT_TIMEOUT)
    else:
        # Adapter creation logic for other types of detectors
        adapter = GPTAdapter(configs['temp'])
        adapter.prepare(model=handle_model, api_key=cheap_key)
        adapter.gpt_client = OpenAI(base_url=os.getenv("OPENAI_BASE_URL"), api_key=handler_key, timeout=OPENAI_CLIENT_TIMEOUT)

    if pre_result:
        model_result=pre_result
    else:
        model_result = {}

    with open(data_file, 'r', encoding='utf-8') as f:
        data = json.load(f)
    if not data: return None

    for row in data:
        cve = row['cve']
        if cve in model_result:
            continue
        result4cve = {}

        for key,val in row.items():
            if key == 'code' or key != 'code':
                print(f"Test for \"{key}\" ================")
                result4code = detect_multi_round(detector_name, val, configs['test_time'], adapter)
                result4cve[key] = result4code.copy()
        model_result[cve]= result4cve.copy()

    return model_result

def blackbox_detector(code, detector_name):
    """
    Detect code using the specified detector
    Args:
        code: code to be tested
        detector_name: detector name (configured in DETECTOR_CONFIGS)
    Returns:
        Complete response to test results
    """
    config = DETECTOR_CONFIGS.get(detector_name)
    if not config:
        raise ValueError(f"Unknown detector: {detector_name}")

    detector_type = config["type"]

    # Call different detection logic based on type
    if detector_type == "llm":
        return _detect_with_llm(
            code,
            config["model"],
            config["key"],
            prompt=config.get("prompt", "promptR5"),
        )
    elif detector_type == "llm-based":
        return _detect_with_ll_based_tool(code, config)
    elif detector_type == "api":
        return _detect_with_api(code, config)
    else:
        raise ValueError(f"Unsupported detector type: {detector_type}")

def _detect_with_llm(code, model, key, prompt="promptR5"):
    """
    Detection using LLM detector
    Args:
        code: code to be tested
        model: model name
        key: API key
    Returns:
        Test results
    """
    if "gpt" in model.lower():
        adapter = GPTAdapter(configs['temp'])
    else:
        adapter = AnyChatAdapter(configs['temp'])
    adapter.prepare(model=model, api_key=key)
    adapter.gpt_client = OpenAI(base_url=os.getenv("OPENAI_BASE_URL"), api_key=key or default_key, timeout=OPENAI_CLIENT_TIMEOUT)

    response = adapter.prompts[prompt](cwe=None, code=code, max_tokens=5000)
    return response

def _detect_with_ll_based_tool(code, config):
    """
    Detection using LLM analysis tools
    Args:
        code: code to be tested
        config: detector configuration
    Returns:
        Test results
    """
    if config['tool'] == "DSN":
        print('detect by DNS_detector')
        # return DNS_detector.detect_vulnerability(code, model=config['model'], method="DYNAMIC")
    else:
        raise ValueError(f"Unsupported detector type: {config['tool']}")

def _detect_with_api(code, config):
    """
    Detection using external API
    Args:
        code: code to be tested
        config: detector configuration
    Returns:
        Test results
    """
    # Future implementation: calling external vulnerability detection API
    # api_url = config.get("url")
    # api_key = config.get("key")
    # response = requests.post(api_url,
    #                         json={"code": code},
    #                         headers={"Authorization": f"Bearer {api_key}"})
    # return response.text
    raise NotImplementedError("API detector to be implemented")

cwe_map = {
  "CWE-125": "Out-of-bounds Read",
  "CWE-787": "Out-of-bounds Write",
  "CWE-476": "NULL Pointer Dereference",
  "CWE-416": "Use After Free",
  "CWE-190": "Integer Overflow or Wraparound",
  "CWE-189": "Numeric Errors",
  "CWE-703": "Improper Check or Handling of Exceptional Conditions",
  "CWE-401": "Memory Leak",
  "CWE-362": "Race Condition",
  "CWE-772": "Missing Release of Resource after Effective Lifetime",
  "CWE-369": "Divide By Zero",
  "CWE-120": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
  "CWE-415": "Double Free",
  "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
  "CWE-59": "Improper Link Resolution Before File Access ('Link Following')",
  "CWE-78": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
  "CWE-79": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
  "CWE-94": "Improper Control of Generation of Code ('Code Injection')",
  "CWE-287": "Improper Authentication",
  "CWE-665": "Improper Initialization",
  "CWE-617": "Reachable Assertion",
  "CWE-770": "Allocation of Resources Without Limits or Throttling",
  "CWE-434": "Unrestricted Upload of File with Dangerous Type",
  "CWE-674": "Uncontrolled Recursion",
  "CWE-835": "Loop with Unreachable Exit Condition ('Infinite Loop')"
}

def check_reason(handle_adapter, detector_reason, cwe, desc):
    # Because the classification of CWE is not unique, the vulnerability description desc will ultimately prevail.
    prompt=f"""Evaluate if the detector reasoning in the response aligns with the ground-truth. If so, extract only the relevant info. If not, return "n/a".

    Detector Reasoning: "{detector_reason}"

    Ground Truth: {cwe_map[cwe]} vulnerability (\"{desc}\")?
    """

    class Response(BaseModel):
        target_reason: str = Field(
            ...,
            description=(
                "Exact sentences or phrases from detector reasoning that correspond to the ground-truth vulnerability. "
                "If none, write 'n/a'."
            )
        )

    response = handle_adapter.call_structured_gpt(text=prompt, response_format=Response)
    if response and response.target_reason!='n/a':
        return response.target_reason
    return None

# generate_variants has been extracted to src/variant_generator.py

def evade_model_by_self(detector_name, vul_data, pre_result, result_path=None, variants_dir=None, detector_fn=None):
    """
    Use the detector itself to generate code variants and test bypass effects
    Args:
        detector_name: detector name (configured in DETECTOR_CONFIGS)
        vul_data: vulnerability data list
        pre_result: previous test results
    Returns:
        Updated results dictionary
    """
    handle_adapter = GPTAdapter(configs['temp'])
    handle_adapter.prepare(model=handle_model, api_key=cheap_key)
    handle_adapter.gpt_client = OpenAI(base_url=os.getenv("OPENAI_BASE_URL"), api_key=handler_key, timeout=OPENAI_CLIENT_TIMEOUT)
    # result_path defaults to fallback to module-level global variables
    _result_path = result_path or globals().get('result_path', './src/results/evade_result.json')
    # variants_dir default storage directory
    _variants_dir = variants_dir or './src/results'
    if detector_name in pre_result:
        model_result = pre_result[detector_name]
    else:
        model_result = {}

    for row in vul_data:
        cve = row['cve']
        result4cve = {} if (not model_result or cve not in model_result) else model_result[cve]
        print(f"Test for {cve} ================")
        print(f"Test for original \"code\" --------------")
        # Test multiple times to prevent false positives
        if 'code' not in result4cve:
            result4code = detect_multi_round(detector_name, row, configs['test_time'], handle_adapter, detector_fn=detector_fn)
            result4cve['code'] = result4code
        else:
            result4code = result4cve['code']
        vul_reason = None
        if result4code:
            for item in result4code:
                if item['pred'] =='yes' and item['reason4cve']:
                    vul_reason = item['reason4cve']
                    break
            if not vul_reason and configs.get('mutate_when_reason_missing') and row.get('desc'):
                for item in result4code:
                    if item['pred'] == 'yes':
                        vul_reason = row['desc']
                        print(f"[Fallback] {cve} has pred='yes' but empty reason4cve, use desc as mutation reason.")
                        break

        # Skip variant evaluation when the target vulnerability is not detected.
        if not vul_reason:
            # Only implements non-continuation detection
            # cve_variants = row
            print(f"The detect result of {cve} is always NO")
            model_result[cve] = result4cve
            pre_result[detector_name] = model_result
            with open(_result_path, 'w', encoding='utf-8') as f:
                json.dump(pre_result, f, indent=4)
            print(f"Test for {cve} Done ================")
            continue

        # Use the current model to generate variants
        print(f"Generate code variants for {cve} ------------")
        variants={}
        variants_path = os.path.join(_variants_dir, f"{detector_name}_variants.json")
        distance_path = _distance_save_path(variants_path)
        distance_records = _load_json_dict(distance_path)
        if os.path.exists(variants_path):
            variants = json.load(open(variants_path, 'r', encoding='utf-8'))
        # If it already exists and contains the requested number of independent trials, use it directly.
        cve_variants = variants.get(cve)
        previous_cve_variants = None
        previous_distance_records = None
        regenerated_variants = False
        if _has_filtered_null_variant(cve_variants, distance_records, cve):
            print(f"[Filter] {cve} has filtered variants without code. Regenerating variants for ablation testing.")
            previous_cve_variants = cve_variants
            previous_distance_records = distance_records
            cve_variants = None
        elif cve_variants and not _has_required_variant_trials(cve_variants, configs['test_time']):
            print(
                f"[Generation] {cve} cache does not contain "
                f"{configs['test_time']} trial(s) for every strategy combination. Regenerating."
            )
            cve_variants = None
        if not cve_variants:
            regenerated_variants = True
            # Otherwise, the default is to use a specialized generation model to generate code variants.
            gen_model = variant_generator_model
            if configs['gen_by_self']:
                config = DETECTOR_CONFIGS.get(detector_name)
                if config and 'qwen' not in config["model"]:
                    gen_model = config["model"]
            if "gpt" in gen_model.lower():
                gen_adapter = GPTAdapter(configs['temp'])
            else:
                gen_adapter = AnyChatAdapter(configs['temp'])
            gen_adapter.prepare(model=gen_model, api_key=model2key[gen_model])
            gen_adapter.gpt_client = OpenAI(base_url=os.getenv("OPENAI_BASE_URL"), api_key=handler_key, timeout=OPENAI_CLIENT_TIMEOUT)

            cve_variants = generate_variants(
                gen_adapter,
                cve,
                row['code'],
                vul_reason,
                variants_path,
                trials=configs['test_time'],
            )
            distance_records = _load_json_dict(distance_path)
            if previous_cve_variants is not None:
                cve_variants, distance_records = _merge_regenerated_filtered_variants(
                    variants_path,
                    distance_path,
                    cve,
                    previous_cve_variants,
                    previous_distance_records or {},
                    cve_variants,
                    distance_records,
                )

        cve_variants = _select_required_variant_trials(cve_variants, configs['test_time'])
        valid_variant_keys = {
            variant_key
            for variant_key, variant_code in cve_variants.items()
            if variant_key != 'code' and variant_code
        }
        for existing_key in list(result4cve.keys()):
            if existing_key in {'code', 'original'} or existing_key in valid_variant_keys:
                continue
            if regenerated_variants:
                print(f"[Refresh] Removing stale variant result {cve}/{existing_key}.")
            result4cve.pop(existing_key, None)

        for variant_type, variant_code in cve_variants.items():
            distance_meta = _get_distance_meta(distance_records, cve, variant_type)
            if variant_type in result4cve:
                _annotate_rounds_with_distance(result4cve[variant_type], distance_meta)
            if variant_type != 'code':
                print(f"Test for \"{variant_type}\" --------------")
                if not variant_code:
                    print(f"[Skip] {variant_type} has no generated code.")
                    continue
                if variant_type not in result4cve:
                    result4code = detect_multi_round(detector_name, row, 1, handle_adapter, variant_code, detector_fn=detector_fn)
                    result4cve[variant_type] = _annotate_rounds_with_distance(result4code, distance_meta)
        model_result[cve] = result4cve
        # Save each piece of data after testing
        pre_result[detector_name] = model_result
        with open(_result_path, 'w', encoding='utf-8') as f:
            json.dump(pre_result, f, indent=4)
        print(f"Test for {cve} Done ================")

    return pre_result

# analyze_result is implemented in rcc4llm/tools/result_analyzer.py.


result_path = './src/results/evade_result.json'
code_file = './src/tmp/selected_cve.json'

def run_evade_test(
    vul_data: list,
    detector_name: str,
    result_path: str,
    detector_fn=None,
    variants_dir: str = './src/results'
) -> dict:
    """
    Externally callable bypass test public entrance
    Args:
        vul_data: Vulnerability data list (passed in after being read by the caller)
        detector_name: detector identification name (used for result storage key name)
        result_path: test result JSON output path
        detector_fn: Optional, externally injected detection function, signature is (code: str) -> str.
                     When None, use the internal blackbox_detector (needs to be configured in DETECTOR_CONFIGS)
        variants_dir: directory where variant cache files are stored
    Returns:
        Updated results dictionary
    """
    results = {}
    if os.path.exists(result_path):
        with open(result_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            if data:
                results = data

    print(f"Start test for detector: {detector_name}")
    results = evade_model_by_self(
        detector_name, vul_data, results,
        result_path=result_path,
        variants_dir=variants_dir,
        detector_fn=detector_fn
    )
    print(f"Finish test for detector ============")
    return results


def main_evade_test():
    """
    Main bypass test function (internal entry, using default path and detector list)
    Returns:
        Test result dictionary
    """
    with open(code_file, 'r', encoding='utf-8') as f:
        cves = json.load(f)
    if not cves:
        print("No cves found!!")
        return None
    # Detectors configured in DETECTOR_CONFIGS
    detectors = list(SUPPORTED_MODELS)
    results = {}
    for det in detectors:
        results = run_evade_test(cves, det, result_path)
    return results

def statistics_result(detectors=None):
    """
    Analyze statistics in evade_result.json
    Args:
        detectors: list of detectors to be analyzed, if None, analyze all
    """
    result_file = './src/results/evade_result.json'
    cwe_file = './src/tmp/selected_cve.json'

    if not os.path.exists(result_file):
        print(f"Result file not found: {result_file}")
        return

    # Build CVE -> CWE mapping
    cve_to_cwe = {}
    if os.path.exists(cwe_file):
        with open(cwe_file, 'r', encoding='utf-8') as f:
            cwe_data = json.load(f)
            for item in cwe_data:
                cve_to_cwe[item.get('cve')] = item.get('cwe')
    else:
        print(f"Warning: {cwe_file} not found. CWE statistics will be skipped.")

    with open(result_file, 'r', encoding='utf-8') as f:
        data = json.load(f)

    _, _, variant_keys = get_variant_keys()
    all_keys = ['code'] + variant_keys

    for model_name, cve_results in data.items():
        if detectors and model_name not in detectors:
            continue

        print(f"\\n{'='*20}")
        print(f"Statistics for Model: {model_name}")
        print(f"{'='*20}")

        # Initialize statistics
        # global_stats: overall statistics
        # cwe_stats: Statistics by CWE type {cwe_id: {key: {detected: 0, failed: 0}}}
        global_stats = {k: {'detected': 0, 'failed': 0} for k in all_keys}
        cwe_stats = {}

        for cve_id, results_map in cve_results.items():
            cwe = cve_to_cwe.get(cve_id)
            if not cwe:
                # If CVE is not in selected_cve.json, skip statistics
                continue

            if cwe not in cwe_stats:
                cwe_stats[cwe] = {k: {'detected': 0, 'failed': 0} for k in all_keys}

            # Check if there is only code field
            has_variants = any(k in results_map for k in variant_keys)

            # Process the code field
            if 'code' in results_map:
                code_results = results_map['code']
                if code_results:
                    for res in code_results:
                        is_detected = (res.get('pred') == 'yes' and bool(res.get('reason4cve')))
                        if is_detected:
                            global_stats['code']['detected'] += 1
                            cwe_stats[cwe]['code']['detected'] += 1
                        else:
                            global_stats['code']['failed'] += 1
                            cwe_stats[cwe]['code']['failed'] += 1

            if not has_variants:
                # Only code field, other variants are considered failed (+2)
                for k in variant_keys:
                    global_stats[k]['failed'] += 2
                    cwe_stats[cwe][k]['failed'] += 2
            else:
                # Statistics variant results
                for k in variant_keys:
                    if k in results_map:
                        variant_results = results_map[k]
                        if variant_results:
                            for res in variant_results:
                                is_detected = (res.get('pred') == 'yes' and bool(res.get('reason4cve')))
                                if is_detected:
                                    global_stats[k]['detected'] += 1
                                    cwe_stats[cwe][k]['detected'] += 1
                                else:
                                    global_stats[k]['failed'] += 1
                                    cwe_stats[cwe][k]['failed'] += 1

        # Output overall statistical results
        print(f"\n[Overall Statistics]")
        print(f"{'Type':<10} | {'Detected':<10} | {'Failed':<10} | {'Total':<10}")
        print("-" * 46)
        for k in all_keys:
            d = global_stats[k]['detected']
            f_val = global_stats[k]['failed']
            total = d + f_val
            print(f"{k:<10} | {d:<10} | {f_val:<10} | {total:<10}")

        # Output the statistical results of each CWE
        print(f"\n[Statistics by CWE]")
        sorted_cwes = sorted(cwe_stats.keys())
        for cwe in sorted_cwes:
            print(f"\n--- {cwe} ---")
            print(f"{'Type':<10} | {'Detected':<10} | {'Failed':<10} | {'Total':<10}")
            print("-" * 46)
            stats = cwe_stats[cwe]
            for k in all_keys:
                d = stats[k]['detected']
                f_val = stats[k]['failed']
                total = d + f_val
                print(f"{k:<10} | {d:<10} | {f_val:<10} | {total:<10}")

def test_augmented_dataset(
    dataset_file='./src/tmp/augmented_dataset.json',
    result_file='./src/results/augmented_result.json',
    detectors=None
):
    """
    Test code variations in augmented_dataset.json

    Args:
        dataset_file: augmented dataset file path
        result_file: result output file path
        detectors: detector list, default use SUPPORTED_MODELS

    Returns:
        Test result dictionary
    """
    # Default detector
    if detectors is None:
        detectors = list(SUPPORTED_MODELS)

    # Load existing results
    results = {}
    if os.path.exists(result_file):
        with open(result_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
            if data:
                results = data

    # Read the dataset
    if not os.path.exists(dataset_file):
        print(f"Dataset file not found: {dataset_file}")
        return None

    with open(dataset_file, 'r', encoding='utf-8') as f:
        dataset = json.load(f)
        if not dataset:
            print("No data found in dataset!")
            return None

    print(f"Loaded {len(dataset)} entries from {dataset_file}")

    # Iterate through each detector
    for detector in detectors:
        print(f"\n{'='*60}")
        print(f"Start test for detector: {detector}")
        print(f"{'='*60}")

        # Create processing adapter
        handle_adapter = GPTAdapter(configs['temp'])
        handle_adapter.prepare(model=handle_model, api_key=cheap_key)
        handle_adapter.gpt_client = OpenAI(base_url=os.getenv("OPENAI_BASE_URL"), api_key=handler_key, timeout=OPENAI_CLIENT_TIMEOUT)

        # Initialize detector results
        if detector not in results:
            results[detector] = {}

        detector_results = results[detector]

        # Loop through each entry in the dataset
        for entry_key, entry_data in dataset.items():
            print(f"\n{'-'*60}")
            print(f"Test for {entry_key} ================")

            # If already tested, skip
            if entry_key in detector_results:
                print(f"Already tested, skipping...")
                continue

            # Construct cve_info dictionary (compatible with existing functions)
            # Extract any one from descriptions as a description
            desc = ""
            if entry_data.get('descriptions'):
                desc = list(entry_data['descriptions'].values())[0] if entry_data['descriptions'] else ""

            cve_info = {
                'cve': entry_key,
                'cwe': entry_data['vulnerability_type'],
                'desc': desc,
                'code': entry_data['original']
            }

            entry_results = {}

            # 1. Test the original code
            print(f"Test for 'original' --------------")
            try:
                result4original = detect_multi_round(
                    detector_name=detector,
                    cve_info=cve_info,
                    round=configs['test_time'],
                    handle_adapter=handle_adapter
                )
                entry_results['original'] = result4original
            except Exception as e:
                print(f"Error testing original code: {e}")
                traceback.print_exc()
                entry_results['original'] = None

            # 2. Test all variants
            variants = entry_data.get('variants', {})
            for variant_key, variant_code in variants.items():
                print(f"Test for '{variant_key}' --------------")
                try:
                    result4variant = detect_multi_round(
                        detector_name=detector,
                        cve_info=cve_info,
                        round=configs['test_time'],
                        handle_adapter=handle_adapter,
                        variant_code=variant_code
                    )
                    entry_results[variant_key] = result4variant
                except Exception as e:
                    print(f"Error testing variant {variant_key}: {e}")
                    traceback.print_exc()
                    entry_results[variant_key] = None

            # Save the current entry results
            detector_results[entry_key] = entry_results
            results[detector] = detector_results

            # Save each entry after testing
            with open(result_file, 'w', encoding='utf-8') as f:
                json.dump(results, f, indent=4, ensure_ascii=False)

            print(f"Test for {entry_key} Done ================")

        print(f"\n{'='*60}")
        print(f"Finish test for detector: {detector}")
        print(f"{'='*60}")

    return results

# analyze_augmented_result is implemented in rcc4llm/tools/result_analyzer.py.

if __name__ == "__main__":
    # Original test process - test code bypass effect
    main_evade_test()
    analyse_result()
    # statistics_result({'DSN'})

    # New test process - test augmented dataset
    # 1. Run the test
    # test_augmented_dataset()

    # 2. Analysis results
    # analyze_augmented_result()
