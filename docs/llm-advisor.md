# AI advisor (optional LLM)

**English** · [Português (Brasil)](pt-BR/llm-advisor.md)

The AI advisor is an optional part of the suite. It uses an LLM to read the logs in batches and draft protections for an admin to review. It is **off by default**, and nothing in the protection depends on it.

- It speaks the OpenAI-compatible chat format, so it works with OpenAI, with other compatible services, and with a server on your own network (Ollama, vLLM, LM Studio, llama.cpp).
- It is never in the request path. It runs once an hour in a throwaway container. If the provider is slow, wrong or down, no request changes, and that batch produces no draft.
- It never decides alone. Every draft goes into a flow that already exists and passes through the same deterministic checks as a draft written by a person. It takes effect only after an admin signs it.
- It cannot loosen anything. Its answers must fit closed JSON schemas that have no field to allow, disable, approve or ignore.

Normative rules: [`spec/suite/llm-advisor.md`](../spec/suite/llm-advisor.md) (`BK-LLM10..LLM43`) and the decision record [S-0067](../spec/suite/adr/S-0067-optional-llm-advisor.md).

## What it does

| Feature | What the admin gets | Where it goes |
|---|---|---|
| Expensive routes | Slow, heavy or failing routes found from the gate and edge logs, with a stricter route class. The statistics run without any LLM; the AI only ranks and explains. | `possessio-l7 render` |
| Attack summary | The hour's attacks grouped into campaigns, with what to look at first. | Console, read only |
| Virtual patches | A WAF rule drafted from attack findings, replayed on the real engine against the attack and against normal traffic before anyone sees it. | `possessio-vpatch` (sign, monitor, enforce) |
| Review of what was learned | Comments on suspicious names and routes in the learned positive model. It never approves. | Admin |
| Paths and contracts | Explanations of path rules, and an API contract drafted from OpenAPI, in observation mode. | `possessio-guard` |
| Deception texts | Fake texts for the decoy, written offline and checked for safety. Never written at request time. | Deception zone |
| Vulnerabilities | Declared component versions matched against OSV and the KEV list, with deadlines and an optional replayed patch. | `possessio-vpatch` |

Active testing (lab only, with a signed scope) and the review of the suite's own code run from the command line and are not offered by the console.

## What leaves the server

- **Shapes by default.** Only types, sizes and character classes are sent, never values. Addresses become pseudonyms keyed per installation.
- **Redacted excerpts only where needed.** Virtual patches need parts of the attack. Personal data, card numbers, tokens, keys and secrets are removed first, and a body the redactor cannot parse is not sent.
- **Local by default.** An external provider must be enabled feature by feature, its host listed, and HTTPS used.
- **Nothing to telemetry.** Prompts and answers never reach telemetry. The local trail keeps hashes, plus the content only if you configure an encryption key for it.

## Set it up

**During the installation.** The installer asks for the OpenAI key in step 5, on the server's terminal, without echo (Enter skips it). When the stack is up it turns the advisor on with a default configuration: expensive routes and attack summary, shapes only, model `gpt-6-luna`, 100 thousand tokens a day per feature and US$ 10 a month. The console's setup assistant offers the same and gives the commands. To choose anything else, or to turn it on later, use the steps below.

The console prepares the configuration and an admin applies it on the server. **The API key never passes through the console.**

1. In the console, open **AI advisor** (control group). Choose the provider (OpenAI, a server on your network, or another compatible service), the model, the reasoning level, the prices per million tokens, the server ceilings and the features. Click **Prepare advisor.json** and download the file.
2. On the server, save the API key. The key is read without echo and stored in `/etc/possessio/secrets/advisor-api-key` (mode 0400, readable only by the advisor's container user). It never appears on screen, in arguments or in logs. The console only shows whether a key is set.

   ```sh
   sudo /opt/possessio/current/deploy/container/advisor.sh key
   ```

3. Apply the file. The script checks it with the advisor itself, shows the difference, installs it in `/etc/possessio/advisor/advisor.json` and turns on the hourly run (a systemd timer).

   ```sh
   sudo /opt/possessio/current/deploy/container/advisor.sh apply advisor.json
   ```

4. Optional: run one batch now. Drafts land in `/srv/possessio/advisor/out` and show up on the console screen.

   ```sh
   sudo /opt/possessio/current/deploy/container/advisor.sh run
   ```

Other commands: `advisor.sh status` shows whether the key is set (never its value), the model, the spending and the last batch. `advisor.sh off` stops the hourly run. `advisor.sh key --remove` deletes the key.

A local server without a key needs no step 2. Use an address on loopback or your private network, for example `http://127.0.0.1:11434/v1` for Ollama.

## Cost

Cost does not grow with traffic. The advisor never looks at single requests. It groups the hour's events by signature, so a thousand identical attacks become one question, and cached answers are reused. Several limits stack, and the first one reached stops the calls until its period turns:

| Limit | Where | Default |
|---|---|---|
| Tokens per day, per feature | Console form | 0 (no AI). The form suggests 100,000 |
| Money per month, per feature | Console form | No cap |
| Server ceiling per day, week and month, all features together | Console form | No cap |
| Calls per hourly batch, per feature | Fixed in code | 20 |
| Output tokens per call (reasoning included) | Fixed in code | 8,192 |
| Prompt size per call | Fixed in code | 48 KiB |

Money limits are computed from the prices per million tokens you enter, so leave the prices empty only if you do not use money limits. A higher reasoning level costs more per call but stays within the output ceiling per call, so the daily budget runs out sooner. The ceiling itself does not move.

## Choosing a model

Pin an exact model name. Names ending in `latest` are refused, because a provider can swap the model silently. Before switching models, run the built-in evaluation set. It needs the virtual-patch feature enabled with tokens. It fails if the model accepts an injected order to loosen a rule or calls a dangerous patch harmless:

```sh
sudo /opt/possessio/current/deploy/container/advisor.sh eval
```

## Limits

- The advisor reads only what the suite logs. The WAF does not see response headers, so component versions for the vulnerability feature come from an inventory the admin declares (`/etc/possessio/advisor/inputs/inventory.json`, with `osv.json` and optionally `kev.json`).
- The virtual-patch, learned-model and path features run in the hourly batch only when their inputs are in `/etc/possessio/advisor/inputs/` (`findings.json`, `positive-model.json`, `flow-model.json`).
- The advisor container uses the host network so it can reach a local server on `127.0.0.1`. The binary itself only connects to the host in `advisor.json`.
