# Setup

Code and data live in this folder. The Python environment and the model live in
Debian (WSL), because Linux programs run faster from the Linux disk.

| Part | Version | Location in Debian |
|---|---|---|
| Python environment | 3.13.5 | `~/venvs/alert-assistant` |
| Ollama | 0.40.26 | `~/.local/ollama` |
| Model | `qwen3.5:4b-q4_K_M`, ID `d8b0f5e9760c`, Apache 2.0 | `~/.ollama` |

## Install on a new machine
1. `python3 -m venv ~/venvs/alert-assistant`
2. `~/venvs/alert-assistant/bin/pip install -r requirements.txt`
3. Download `ollama-linux-amd64.tar.zst` for v0.40.26 from the official Ollama
   GitHub releases page, check its SHA-256, and unpack it into `~/.local/ollama`.
4. Start the server (below), then run
   `~/.local/ollama/bin/ollama pull qwen3.5:4b-q4_K_M`

## Run
From this folder in Debian, terminal 1 (leave it open):

    bash scripts/start_ollama.sh

Terminal 2:

    ~/venvs/alert-assistant/bin/python scripts/smoke_test.py

## Setup check, 2026-12-30
Two runs passed the format check. The first took 183.2 s, the second 1.2 s.
The model ran 100% on the GPU. This says nothing about accuracy on alerts.

## Triage the alerts
With the server running, in terminal 2:

    ~/venvs/alert-assistant/bin/python scripts/triage.py --runs 3
    ~/venvs/alert-assistant/bin/python scripts/compare.py

Keep a laptop plugged in. On battery the GPU was limited to 10 W, and speed fell
from about 36 to 2.5 tokens per second.
