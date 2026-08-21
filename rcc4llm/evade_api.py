"""
RCC4LLM robustness testing public API

Provides calls to external detectors to test the robustness of their adversarial code variants.

How to use:
    1. Directly pass in the detection function:
        from rcc4llm.evade_api import test_robustness, analyze_results

        def my_detector(code: str) -> str:
            # Your detection logic
            return "Prediction: yes\\nReason: Buffer overflow ..."

        results = test_robustness(detector_fn=my_detector, ...)

    2. Called across virtual environments (detector runs in .venv):
        from rcc4llm.evade_api import make_subprocess_detector, test_robustness

        detector = make_subprocess_detector(
            python_path='/path/to/project/.venv/bin/python',
            script_path='/path/to/project/detect_cli.py'
        )
        results = test_robustness(detector_fn=detector, ...)

    3. Call via HTTP API:
        from rcc4llm.evade_api import make_http_detector, test_robustness

        detector = make_http_detector(url='http://localhost:8000/detect')
        results = test_robustness(detector_fn=detector, ...)
"""

import json
import os
import subprocess
import sys
import time
from typing import Callable, Optional, Union
from pathlib import Path

HTTP_DETECTOR_TIMEOUT = (30, 120)

# Make sure the project root directory is in sys.path
_PROJECT_ROOT = str(Path(__file__).parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)


# ──────────────────────────────────────────────
# Detector packaging tool
# ──────────────────────────────────────────────

def make_subprocess_detector(
    python_path: str,
    script_path: str,
    timeout: int = 120,
    extra_args: list = None,
    extra_args_builder: Callable[[dict], list] = None,
    max_retries: int = 2,
    retry_delay: float = 2.0,
) -> Callable[[str], str]:
    """
    Encapsulate a detector running in another virtual environment as a callable function.

    External script communication protocol:
    - Read the C/C++ code to inspect from stdin.
    - Write a free-text detection result to stdout, including the vulnerability
      decision and rationale.

    Args:
        python_path: Python interpreter path (such as '/path/to/project/.venv/bin/python')
        script_path: Detection script path
        timeout: timeout seconds (default 120 seconds)
        extra_args: additional command line arguments passed to the script
        extra_args_builder: Dynamically generate command line parameters based on current sample information
        max_retries: Maximum number of retries after first failure
        retry_delay: Number of seconds to wait before each retry

    Returns:
        detector_fn: callable detection function with signature (code: str) -> str

    Example:
        detector = make_subprocess_detector(
            python_path='/home/user/my_project/.venv/bin/python',
            script_path='/home/user/my_project/detect_cli.py'
        )
        result_text = detector("void foo() { strcpy(buf, input); }")
    """
    python_path = str(Path(python_path).resolve())
    script_path = str(Path(script_path).resolve())

    if not os.path.isfile(python_path):
        raise FileNotFoundError(f"Python interpreter does not exist: {python_path}")
    if not os.path.isfile(script_path):
        raise FileNotFoundError(f"Detection script does not exist: {script_path}")

    def detector_fn(code: str, cve_info: dict = None) -> str:
        cmd = [python_path, script_path]
        if extra_args:
            cmd.extend(extra_args)
        if extra_args_builder and cve_info:
            cmd.extend(extra_args_builder(cve_info))

        attempts = max(1, max_retries + 1)
        last_error = None
        for attempt in range(1, attempts + 1):
            try:
                result = subprocess.run(
                    cmd,
                    input=code,
                    capture_output=True,
                    text=True,
                    timeout=timeout
                )
            except subprocess.TimeoutExpired:
                last_error = RuntimeError(
                    f"Detector execution timeout ({timeout} seconds)"
                )
            else:
                if result.returncode != 0:
                    stderr_msg = result.stderr.strip() if result.stderr else "Unknown error"
                    last_error = RuntimeError(
                        f"Detector execution failed (returncode={result.returncode}):\n{stderr_msg}"
                    )
                else:
                    output = result.stdout.strip()
                    if output:
                        return output
                    stderr_msg = result.stderr.strip() if result.stderr else "stderr is empty"
                    last_error = RuntimeError(
                        f"The detector returned no output (stderr: {stderr_msg})"
                    )

            if attempt < attempts:
                print(
                    f"[retry] detector subprocess failed on attempt {attempt}/{attempts}: {last_error}",
                    file=sys.stderr,
                )
                time.sleep(retry_delay)

        raise last_error if last_error is not None else RuntimeError("Detector execution failed")

    detector_fn.accepts_cve_info = True
    return detector_fn


def make_http_detector(
    url: str,
    timeout: int | tuple[int, int] = HTTP_DETECTOR_TIMEOUT,
    headers: dict = None,
    code_field: str = "code",
    result_field: str = None
) -> Callable[[str], str]:
    """
    Encapsulate detectors provided via the HTTP API as callable functions.

    Args:
        url: URL of the detection API
        timeout: request timeout seconds
        headers: additional HTTP headers
        code_field: Code field in the request JSON (default: "code")
        result_field: Result field in the response JSON; use the complete response
            body when this is None

    Returns:
        detector_fn: callable detection function with signature (code: str) -> str
    """
    import requests

    def detector_fn(code: str) -> str:
        _headers = {"Content-Type": "application/json"}
        if headers:
            _headers.update(headers)

        resp = requests.post(
            url,
            json={code_field: code},
            headers=_headers,
            timeout=timeout
        )
        resp.raise_for_status()

        if result_field:
            try:
                return resp.json()[result_field]
            except (json.JSONDecodeError, KeyError):
                return resp.text
        return resp.text

    return detector_fn


# ──────────────────────────────────────────────
# Robustness test
# ──────────────────────────────────────────────

def test_robustness(
    detector_fn: Callable[[str], str],
    vul_data: Union[list, str],
    detector_name: str = "external_detector",
    result_path: str = None,
    variants_dir: str = None,
    test_rounds: int = 2,
    temperature: float = 0.0,
    gen_by_self: bool = False,
    mutate_when_reason_missing: bool = False,
) -> dict:
    """
    Test the robustness of the detector against adversarial code variants.

    Workflow:
    1. Use the detector to conduct multiple rounds of detection on the original vulnerable code.
    2. If the target vulnerability is detected, generate adversarial variants
       from non-empty subsets of the four transformation rules.
    3. For each strategy combination, generate test_rounds independent trial
       variants and evaluate each trial once.
    4. Save complete results and support resuming interrupted evaluations.

    Args:
        detector_fn: detection function, signature is (code: str) -> str
                     Input: C/C++ source code to be instrumented
                     Output: Free-text detection result containing a vulnerability
                     decision and rationale
        vul_data: vulnerability data, supports two formats:
                  - list: [{"cve": "CVE-...", "cwe": "CWE-...", "desc": "...", "code": "..."}]
                  - str: JSON file path
        detector_name: detector identification name (key name and file name used for result storage)
        result_path: test result JSON output path
                     Default: ./robustness_results/{detector_name}_result.json
        variants_dir: directory where variant cache files are stored (default is the same directory as result_path)
        test_rounds: independent generation-and-test trials per strategy combination;
            also used as original-code detection attempts (default 2)
        temperature: LLM temperature parameter, used for internal result parsing (default 0.0)
        gen_by_self: Use the detector's model for generation when True; otherwise
            use the default public model
        mutate_when_reason_missing: Fall back to desc when pred='yes' but
            reason4cve is empty

    Returns:
        Complete dictionary of test results
    """
    from rcc4llm.evade_detection import configs, run_evade_test

    # Set configuration
    configs['test_time'] = test_rounds
    configs['temp'] = temperature
    configs['gen_by_self'] = gen_by_self
    configs['mutate_when_reason_missing'] = mutate_when_reason_missing

    # Handle vulnerability data input
    if isinstance(vul_data, str):
        if not os.path.exists(vul_data):
            raise FileNotFoundError(f"Vulnerability data file does not exist: {vul_data}")
        with open(vul_data, 'r', encoding='utf-8') as f:
            vul_data = json.load(f)

    if not vul_data:
        print("[Warning] Vulnerability data is empty!")
        return {}

    # Verify data format
    required_fields = {'cve', 'cwe', 'desc', 'code'}
    for i, item in enumerate(vul_data):
        missing = required_fields - set(item.keys())
        if missing:
            raise ValueError(f"Vulnerability item {i} is missing required fields: {missing}")

    # Set default path
    if result_path is None:
        result_dir = os.path.join(_PROJECT_ROOT, 'robustness_results')
        os.makedirs(result_dir, exist_ok=True)
        result_path = os.path.join(result_dir, f'{detector_name}_result.json')

    result_dir = os.path.dirname(os.path.abspath(result_path))
    os.makedirs(result_dir, exist_ok=True)

    if variants_dir is None:
        variants_dir = result_dir
    os.makedirs(variants_dir, exist_ok=True)

    print(f"\n{'='*60}")
    print(f"RCC4LLM robustness test")
    print(f"{'='*60}")
    print(f"Detector: {detector_name}")
    print(f"Variant trials per strategy combination: {test_rounds}")
    print(f"Number of vulnerability samples: {len(vul_data)}")
    print(f"Result path: {result_path}")
    print(f"Variant cache: {variants_dir}")
    print(f"{'='*60}\n")

    results = run_evade_test(
        vul_data=vul_data,
        detector_name=detector_name,
        result_path=result_path,
        detector_fn=detector_fn,
        variants_dir=variants_dir
    )

    print(f"\nTest completed! The results have been saved to: {result_path}")
    return results


def test_original_code_only(
    detector_fn: Callable[[str], str],
    vul_data: Union[list, str],
    detector_name: str = "external_detector",
    result_path: str = None,
    test_rounds: int = 2,
    temperature: float = 0.0,
) -> dict:
    """
    Only the original code is tested, no variants are generated or tested.

    Args:
        detector_fn: detection function, signature is (code: str) -> str
        vul_data: Vulnerability data list or JSON file path
        detector_name: detector identification name
        result_path: result JSON output path
        test_rounds: number of test rounds for each original code sample
        temperature: LLM temperature parameter, used for internal result analysis

    Returns:
        A dictionary containing only the test results of the original code, with the structure:
        {detector_name: {cve: {"code": [...]}}}
    """
    from rcc4llm.evade_detection import (
        configs,
        detect_multi_round,
        GPTAdapter,
        handle_model,
        cheap_key,
        handler_key,
        OPENAI_CLIENT_TIMEOUT,
        OpenAI,
    )

    configs['test_time'] = test_rounds
    configs['temp'] = temperature

    if isinstance(vul_data, str):
        if not os.path.exists(vul_data):
            raise FileNotFoundError(f"Vulnerability data file does not exist: {vul_data}")
        with open(vul_data, 'r', encoding='utf-8') as f:
            vul_data = json.load(f)

    if not vul_data:
        print("[Warning] Vulnerability data is empty!")
        return {}

    required_fields = {'cve', 'cwe', 'desc', 'code'}
    for i, item in enumerate(vul_data):
        missing = required_fields - set(item.keys())
        if missing:
            raise ValueError(f"Vulnerability item {i} is missing required fields: {missing}")

    if result_path is None:
        result_dir = os.path.join(_PROJECT_ROOT, 'robustness_results')
        os.makedirs(result_dir, exist_ok=True)
        result_path = os.path.join(result_dir, f'{detector_name}_result.json')

    result_dir = os.path.dirname(os.path.abspath(result_path))
    os.makedirs(result_dir, exist_ok=True)

    print(f"\n{'='*60}")
    print("RCC4LLM original code detection")
    print(f"{'='*60}")
    print(f"Detector: {detector_name}")
    print(f"Number of test rounds: {test_rounds}")
    print(f"Number of vulnerability samples: {len(vul_data)}")
    print(f"Result path: {result_path}")
    print(f"{'='*60}\n")

    results = {}
    if os.path.exists(result_path):
        with open(result_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            if data:
                results = data

    model_result = results.get(detector_name, {})

    # Reuse multi-round detection and parsing, but persist only original-code results.
    handle_adapter = GPTAdapter(configs['temp'])
    handle_adapter.prepare(model=handle_model, api_key=cheap_key)
    handle_adapter.gpt_client = OpenAI(
        base_url=os.getenv("OPENAI_BASE_URL"),
        api_key=handler_key,
        timeout=OPENAI_CLIENT_TIMEOUT,
    )

    for row in vul_data:
        cve = row['cve']
        result4cve = {} if cve not in model_result else model_result[cve]
        print(f"Test for {cve} ================")
        print('Test for original "code" --------------')
        if 'code' not in result4cve:
            result4cve['code'] = detect_multi_round(
                detector_name,
                row,
                test_rounds,
                handle_adapter,
                detector_fn=detector_fn,
            )
        else:
            print(f"[reuse] {cve} code already exists, skip detection.")

        model_result[cve] = result4cve
        results[detector_name] = model_result
        with open(result_path, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=4, ensure_ascii=False)
        print(f"Test for {cve} Done ================")

    print(f"\nTest completed! The results have been saved to: {result_path}")
    return results


# ──────────────────────────────────────────────
# Result analysis
# ──────────────────────────────────────────────

def analyze_results(
    result_path: str,
    detectors: list = None,
    cwe_file: str = None
) -> dict:
    """
    Analyze the robustness test results and count various indicators such as bypass success rate.

    Internally, it will be delegated to the enhanced tool function analyze_result, which supports:
    - Evasion Rate/Detect Rate calculation
    - Multidimensional statistics (Overall, by CWE, by Variant Type)
    - Summary of metrics across detectors
    - CSV result export

    Args:
        result_path: test result JSON file path (output file of test_robustness)
        detectors: list of detector names to be analyzed, None means analyze all
        cwe_file: optional, externally passed CVE -> CWE mapping file path

    Returns:
        Dictionary of analysis results, including escaped CVE lists, etc.
    """
    from rcc4llm.tools.result_analyzer import analyse_result

    # When not explicitly passed in, fall back to the project's default CWE mapping file
    if cwe_file is None:
        cwe_file = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(result_path))),
            "tmp",
            "selected_cve.json"
        )

    if not os.path.exists(result_path):
        print(f"The result file does not exist: {result_path}")
        return {}

    print(f"\n[{result_path}] Enable robust multidimensional analysis...")
    analysis = analyse_result(
        result_file=result_path,
        cwe_file=cwe_file,
        detectors=detectors
    )

    return analysis or {}
