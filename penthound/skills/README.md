# 📚 Penthound Skills

## 🎯 Overview

Skills are specialized knowledge packages that enhance Penthound agents with deep expertise in specific vulnerability types, technologies, and testing methodologies. Each skill provides advanced techniques, practical examples, and validation methods that go beyond baseline security knowledge.

---

## 🏗️ Architecture

### How Skills Work

When an agent is created, it can load up to 5 specialized skills relevant to the specific subtask and context at hand:

```python
# Agent creation with specialized skills
create_agent(
    task="Test authentication mechanisms in API",
    name="Auth Specialist",
    skills="authentication_jwt,business_logic"
)
```

The skills are dynamically injected into the agent's system prompt, allowing it to operate with deep expertise tailored to the specific vulnerability types or technologies required for the task at hand.

---

## 📁 Skill Categories

| Category | Purpose | Examples |
|----------|---------|----------|
| **`/vulnerabilities`** | Advanced testing for core vulnerability classes | `sql_injection`, `idor`, `insecure_deserialization`, `command_injection`, `account_takeover` |
| **`/frameworks`** | Stack-specific testing methods | `django`, `express`, `fastapi`, `nextjs`, `flask`, `rails`, `aspnet_core`, `react`, `vue` |
| **`/technologies`** | Third-party SaaS integrations | `supabase`, `auth0`, `mongodb`, `redis`, `keycloak`, `jenkins`, `github_actions`, `cloudflare` |
| **`/protocols`** | Protocol-specific patterns | `graphql`, `websocket`, `grpc`, `saml`, `mqtt`, `amqp`, `oauth_device_flow` |
| **`/ai_llm`** | LLM and AI application security | `llm_prompt_injection`, `llm_owasp_top10`, `rag_security`, `mcp_server` |
| **`/mobile`** | Mobile app and backend security | `android`, `ios`, `mobile_api` |
| **`/tooling`** | Sandbox CLI playbooks | `nuclei`, `httpx`, `ffuf`, `dalfox`, `nikto`, `amass`, `dnsx`, `jwt_tool`, `prowler` |
| **`/cloud`** | Cloud provider security | `aws`, `gcp`, `azure`, `kubernetes`, `digitalocean`, `oracle_cloud` |
| **`/reconnaissance`** | Information gathering | `passive_osint`, `active_recon`, `content_discovery`, `github_dorking` |
| **`/custom`** | Domain checklists and specialized workflows | `source_aware_sast`, `owasp_api_top10`, `fintech_logic` |

Notable source-aware skills:
- `source_aware_whitebox` (coordination): white-box orchestration playbook
- `source_aware_sast` (custom): semgrep/AST/secrets/supply-chain static triage workflow

---

## 🎨 Creating New Skills

### What Should a Skill Contain?

A good skill is a structured knowledge package that typically includes:

- **Advanced techniques** - Non-obvious methods specific to the task and domain
- **Practical examples** - Working payloads, commands, or test cases with variations
- **Validation methods** - How to confirm findings and avoid false positives
- **Context-specific insights** - Environment and version nuances, configuration-dependent behavior, and edge cases
- **YAML frontmatter** - `name` and `description` fields for skill metadata

Skills focus on deep, specialized knowledge to significantly enhance agent capabilities. They are dynamically injected into agent context when needed.

---

## 🤝 Contributing

Community contributions are more than welcome — contribute new skills via pull requests or issues to help expand the collection and improve extensibility for Penthound agents.

---

> [!NOTE]
> **Work in Progress** - Ongoing expansion focuses on coordination playbooks and niche protocol/framework coverage. Core categories above are actively maintained.
