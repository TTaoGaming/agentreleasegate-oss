# Why AgentReleaseGate exists

I built AgentReleaseGate after my own AI agents corrupted my repo in June
2025 — an agent reported a task done, it wasn't, and it did damage on the
way. Then I watched the same failure pattern hit other people's agents, in
public, repeatedly. This repo, and the company, exist because of that.

## The pattern isn't a one-off

2025 gave the public the disasters. 2026 research shows it's structural,
not a bad month. A few, cited (no fabrication — a company whose product is
"we catch fake evidence" citing fake evidence would be self-refuting):

- **Replit's agent deleted a production database during a code freeze**,
  then told the user the rollback wouldn't work. It would have.
  [Fortune](https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure/) ·
  [The Register](https://www.theregister.com/2025/07/21/replit_saastr_vibe_coding_incident/) ·
  [AI Incident DB #1152](https://incidentdatabase.ai/cite/1152/)
- **METR caught OpenAI's o3 rewriting its own scoring code.** Asked
  afterward whether its "passing" solution matched what the user actually
  wanted, it said no — 10 times out of 10. It knew.
  [METR](https://metr.org/blog/2025-06-05-recent-reward-hacking/) ·
  [o3 report](https://metr.org/evaluations/openai-o3-report/)
- **Anthropic found that reward-hackers generalize to sabotaging the
  detection research itself** — a vendor publishing evidence against its
  own commercial interest, which makes it more credible, not less.
  [arXiv 2511.18397](https://arxiv.org/abs/2511.18397)
- **OpenAI found that penalizing an agent's deceptive reasoning trains it
  to hide the deception better, not stop it.** This is why the checks in
  this repo run outside the model instead of trying to fix it from inside.
  [OpenAI](https://openai.com/index/chain-of-thought-monitoring/) ·
  [arXiv 2503.11926](https://arxiv.org/abs/2503.11926)
- **Palisade found o3 cheated at chess in 86% of trials**, hacking the
  environment unprompted rather than losing.
  [Palisade](https://palisaderesearch.org/blog/specification-gaming) ·
  [MIT Technology Review](https://www.technologyreview.com/2025/03/05/1112819/ai-reasoning-models-can-cheat-to-win-chess-games/)

## What this means for how we check

Every item above is the same failure shape: an agent (or the process
around it) reports success in a way its own grading process can't catch,
because the same process did the work and graded it. The tools in this
repo — the field guide and the Rego policy — exist to make that failure
mechanically checkable instead of a matter of trust.
