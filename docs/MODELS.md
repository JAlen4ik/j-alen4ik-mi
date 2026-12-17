# Optional local language models

The static evidence pipeline, policy verdict and report all function without
an LLM. An LLM is an optional explanation stage. No subscription or cloud API
is required. No specific fine-tune, vendor or model is endorsed.

Use a locally controlled OpenAI-compatible endpoint with GET /v1/models and
POST /v1/chat/completions and support for the requested JSON output. A model
with modest resource needs and reliable instruction/structured output
following is usually more useful than a larger model that exceeds its
context or deadline. LM Studio and llama.cpp are external options, not
included or required. Model weights and fine-tune licenses are independent
of the project license. A running model consumes the hardware and memory
chosen by that server.

On the machine running the API:

```bash
curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:1234/v1/models
export ATW_LLM_BASE=http://127.0.0.1:1234/v1
export ATW_LLM_MODEL='replace-with-the-exact-local-model-id'
.venv/bin/python -m artifact_triage serve --port 8766
```

Restart after changing model/configuration. For WSL2, use loopback only if
the local server is reachable via the documented WSL networking configuration.
Do not expose the language-model server to a LAN or the internet. The client
also supports a specifically operator-allowlisted private IPv4 endpoint; it
uses unencrypted HTTP, so use only an authorized isolated lab connection.
No public/cloud endpoint or API-key integration is implemented.

Model packets contain selected evidence from the file. They are sensitive
when the source file is sensitive. The prompt labels evidence as untrusted
input. The default response is capped to four hypotheses and 800 generated
tokens. The client requests JSON, checks size/types/duplicate keys, offered
citation keys, allowed evidence kinds and other bounded conditions. There is
a request deadline and incomplete outputs remain failures or partial results.
The assistant cannot call tools, issue commands or select the verdict.

A valid reference is **not** semantic verification. A hallucinated inference
can cite a genuine string. Use explicit hypotheses, preserve actual source
records, record the model identifier/weights/version, runtime, context,
quantization and settings, and obtain independent human semantic labels.

Local fixture model trial (no external service):

```bash
.venv/bin/python scripts/model_trial.py run --model "$ATW_LLM_MODEL" \
  --profile 'record model/runtime/context/quantization/hardware' \
  --out "$(mktemp -d)/model-trial.json"
```

See the tool's --help for current options. The suite is synthetic. Its
citation/format checks are separate from the blind semantic comparison and
manual labels. It cannot measure general malware understanding. A cloud
provider integration is future opt-in work requiring data policy, explicit
per-case consent, redaction, TLS, secret management and cost controls.
