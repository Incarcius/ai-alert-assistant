#!/usr/bin/env bash
# Start the local model server. Leave it running; stop it with Ctrl+C.
# 127.0.0.1 means only this computer can reach it.
export OLLAMA_HOST=127.0.0.1:11434
exec "$HOME/.local/ollama/bin/ollama" serve
