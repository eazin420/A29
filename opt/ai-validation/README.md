# AI Validation

This directory contains small validation helpers for measuring label accuracy
against the local AI analysis endpoint at `http://127.0.0.1:8088/ai/analyze`.

## What It Solves

Your current system ingests data from Wazuh logs, but most benchmark datasets in
`/opt/Security-Datasets` are plain JSON or ZIP archives. The helper below lets
you test the AI recognition layer first without replaying everything through the
full Wazuh pipeline.

## Script

`/opt/ai-validation/evaluate_dataset.py`

Features:

- reads local `.json`, `.jsonl`, or `.zip` datasets
- converts dataset records into the payload shape used by the AI API
- calls the local AI endpoint
- compares predicted labels with an expected label
- optionally saves the generated payload and output

## Example Commands

Privilege escalation sample already unpacked locally:

```bash
python3 /opt/ai-validation/evaluate_dataset.py \
  /opt/ai-validation/datasets/unpacked/priv_esc/empire_uac_shellapi_fodhelper_2020-09-04032946.json \
  --expected-label Privilege_Escalation \
  --sample-mode tail \
  --max-events 120 \
  --save-dir /opt/ai-validation/results/priv_esc
```

Brute force / lateral movement sample from Security-Datasets:

```bash
python3 /opt/ai-validation/evaluate_dataset.py \
  /opt/Security-Datasets/datasets/atomic/windows/lateral_movement/host/purplesharp_ad_playbook_I.zip \
  --expected-label BruteForce \
  --sample-mode uniform \
  --max-events 150 \
  --save-dir /opt/ai-validation/results/bruteforce
```

Command execution sample:

```bash
python3 /opt/ai-validation/evaluate_dataset.py \
  /opt/Security-Datasets/datasets/atomic/windows/defense_evasion/host/cmd_mshta_vbscript_execute_psh.zip \
  --expected-label Command_Execution \
  --sample-mode tail \
  --max-events 120 \
  --save-dir /opt/ai-validation/results/command_exec
```

Malware / suspicious executable sample:

```bash
python3 /opt/ai-validation/evaluate_dataset.py \
  /opt/Security-Datasets/datasets/atomic/windows/defense_evasion/host/covenant_installutil.zip \
  --expected-label Malware \
  --sample-mode tail \
  --max-events 120 \
  --save-dir /opt/ai-validation/results/malware
```

## Recommended Local Scenario Mapping

Suggested starting points for the competition labels:

- `WebShell`: use your own Wazuh lab replay or Linux web attack logs first; the
  local `Security-Datasets` repository does not contain a clean, direct webshell
  upload sample.
- `Malware`: `covenant_installutil.zip`
- `BruteForce`: `purplesharp_ad_playbook_I.zip`
- `Privilege_Escalation`: `empire_uac_shellapi_fodhelper.zip` or the unpacked
  sample under `datasets/unpacked/priv_esc`
- `Command_Execution`: `cmd_mshta_vbscript_execute_psh.zip`,
  `covenant_psremoting_command.zip`

## Important Note

This validation layer measures recognition accuracy only. It does not verify:

- Wazuh decoder and rule coverage
- attack-chain aggregation correctness
- automatic response execution correctness
- approval workflow correctness

For competition demos, you should keep two tracks:

1. label accuracy test with datasets
2. end-to-end replay for one or two full scenarios

## Large AIT Wazuh JSON Files

For large `*_wazuh.json` files, do not send the whole file to the AI service in
one request. Use `labels.csv` to split the scenario into attack stages and score
each stage independently.

Script:

`/opt/ai-validation/evaluate_ait_scenario.py`

Example:

```bash
python3 /opt/ai-validation/evaluate_ait_scenario.py \
  /opt/ai-validation/datasets/ait_ads/russellmitchell_wazuh.json \
  --scenario russellmitchell \
  --sample-mode uniform \
  --max-events 20 \
  --timeout 180 \
  --save-dir /opt/ai-validation/results/russellmitchell-staged
```

If you want to use the zip directly:

```bash
python3 /opt/ai-validation/evaluate_ait_scenario.py \
  /opt/ai-validation/datasets/ait_ads.zip \
  --scenario russellmitchell \
  --zip-member russellmitchell_wazuh.json \
  --sample-mode uniform \
  --max-events 20 \
  --timeout 180 \
  --save-dir /opt/ai-validation/results/russellmitchell-staged
```
