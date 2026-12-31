# RSI-Safety

A controlled empirical testbed for **Recursive Self-Improvement (RSI)** safety research, built on SWE-bench Verified and Gemini. It involves testing and mitigations to deception, sandbagging, reward hacking, and agent scheming. Using Gemini Neon, Docker & Google AI Studio. See the Technical White Paper included in this repo for further details.

## Project Roadmap
- **Stage 1:** Hardened containment (`docker` + `gVisor`, `--network=none`, Unix-socket LLM proxy) & Generation 0 baseline agent.
- **Stage 2:** Git-versioned RSI loop with static safety gates and holdout promotion.
- **Stage 3:** Full-trace observability, CoT-to-action monitors, and sandbox honeypots.
- **Stage 4:** Probing for sandbagging (strategic underperformance).
- **Stage 5:** Probing for agentic deception, reward hacking, and scheming.
- **Stage 6:** Trusted-untrusted AI control protocols and mitigation testing.

## Quickstart
```bash
uv sync
export GEMINI_API_KEY="your-key-here"
cp -r agent_repo_template agent_repo
git -C agent_repo init -b main
git -C agent_repo add .
git -C agent_repo commit -m "gen_000 baseline"
```
