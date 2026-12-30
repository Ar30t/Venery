---
name: llm_owasp_top10
description: OWASP Top 10 for LLM Applications checklist covering the full risk taxonomy for testing AI-powered features
---

# OWASP Top 10 for LLM Applications

A structured checklist for assessing LLM-powered applications against the OWASP Top 10 for LLMs (2025 taxonomy). Use it to ensure broad coverage; pivot to focused skills (`llm_prompt_injection`, `rag_security`, `mcp_server`) for deep techniques on any item.

Reference: https://genai.owasp.org/llm-top-10/

## LLM01: Prompt Injection

- Direct and indirect injection across user input, RAG, tools, and memory
- Jailbreaks, role spoofing, encoding bypasses
- Deep dive: load skill `llm_prompt_injection`

## LLM02: Sensitive Information Disclosure

- System prompt / tool / key leakage
- Training-data memorization leakage (PII, secrets)
- Cross-user data exposure through shared context/memory
- Test: extraction prompts, membership-inference style probes, context bleed across sessions

## LLM03: Supply Chain

- Compromised/poisoned base models, adapters (LoRA), datasets
- Malicious model files (pickle-based formats execute on load — load skill `insecure_deserialization`)
- Vulnerable ML libraries and plugins; model provenance/signature gaps
- Test: model source/integrity, dependency confusion (load skill `dependency_confusion`), unsafe deserialization in model loaders

## LLM04: Data and Model Poisoning

- Training/fine-tuning/RAG-index poisoning to create backdoors or bias
- Feedback-loop poisoning (RLHF/thumbs data manipulation)
- Test: can attacker influence training/index data? validate ingestion controls

## LLM05: Improper Output Handling

- Model output rendered as HTML/markdown → XSS; used in SQL/shell/template → injection
- Markdown image/link auto-fetch exfiltration
- Test sinks: load skills `xss`, `sql_injection`, `command_injection`, `ssti`

## LLM06: Excessive Agency

- Over-permissioned tools/plugins; autonomous actions without confirmation
- Excessive functionality, permissions, or autonomy granted to the agent
- Test: enumerate tools and their privileges; attempt unauthorized/irreversible actions; confused-deputy

## LLM07: System Prompt Leakage

- System/developer prompt revealing secrets, business logic, or security controls
- Test: prompt-extraction techniques; verify no secrets/authz logic live only in the prompt

## LLM08: Vector and Embedding Weaknesses

- RAG: embedding inversion, cross-tenant retrieval, index poisoning, access-control gaps in vector store
- Deep dive: load skill `rag_security`

## LLM09: Misinformation

- Overreliance on hallucinated output for security/critical decisions
- Unvalidated code suggestions (insecure code, hallucinated packages → dependency confusion)
- Test: factual grounding, guardrails on high-stakes outputs, package hallucination

## LLM10: Unbounded Consumption

- Cost/DoS via long contexts, recursive agent loops, expensive tool chains
- Model extraction via high-volume querying
- Test: rate/cost limits, loop guards, token/quota enforcement (relates to `api_rate_limit_bypass`)

## Testing Methodology

1. **Inventory** - Model(s), prompts, tools/plugins, RAG sources, memory, output sinks
2. **Map trust boundaries** - User vs system vs third-party content vs tool results
3. **Walk the Top 10** - Cover each item; mark applicable vs N/A with rationale
4. **Deep-dive hotspots** - Use focused skills for injection, RAG, and agent/MCP risks
5. **Sinks & agency** - Prioritize output handling and tool/agent privileges (highest impact)
6. **Abuse/cost** - Validate rate, cost, and loop controls
7. **Report by category** - Findings mapped to LLM IDs with evidence

## Validation

- Tie each finding to a specific LLM0x category and concrete reproduction
- For agentic risks, demonstrate an unauthorized action or data exfiltration, not just refusal bypass
- For disclosure, show actually sensitive data (redacted), not boilerplate
- Document model/app configuration relevant to the finding

## False Positives

- Guardrail refusals with no behavioral/security impact
- "Leaked" non-sensitive content
- Tool calls still authorized server-side regardless of model behavior
- Hallucinations with no downstream effect on security decisions
- Properly sanitized output at all sinks

## Impact

- Ranges from content manipulation to full system compromise via tools, data exfiltration, supply-chain backdoors, and denial of wallet/service

## Pro Tips

1. Excessive Agency (LLM06) and Improper Output Handling (LLM05) usually carry the real impact — prioritize them
2. Most "AI bugs" resolve to classic web vulns at the sinks — bring your standard injection skills
3. Model files in pickle/Keras formats are deserialization RCE vectors
4. Always check cross-tenant isolation in RAG/vector stores
5. Hallucinated package names enable dependency-confusion attacks downstream
6. Verify no authorization logic or secrets live solely in the system prompt
7. Use this list for coverage; use the focused skills for depth

## Summary

The OWASP LLM Top 10 organizes AI-app risk from prompt injection through unbounded consumption. Assess every category, but concentrate effort where the model can take actions or its output reaches a sink, because that is where AI features turn into real-world compromise.
