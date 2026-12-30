---
name: rag_security
description: RAG and vector store security testing for index poisoning, cross-tenant retrieval, embedding inversion, and access control gaps
---

# RAG & Vector Store Security

Retrieval-Augmented Generation pipelines pull documents from a vector store and inject them into the model's context. This creates distinct risks: poisoning the index to control model behavior (indirect prompt injection at scale), cross-tenant data leakage through retrieval, weak access control at the vector layer, and embedding-based information leakage.

## Attack Surface

**Scope**
- Ingestion pipeline (uploads, crawlers, connectors to email/Slack/Drive/GitHub)
- Vector databases (Pinecone, Weaviate, Qdrant, Milvus, pgvector, Chroma, OpenSearch/Elasticsearch kNN)
- Embedding model and similarity search
- Retrieval → prompt assembly → model
- Metadata filters used for tenant/permission scoping

## Key Vulnerabilities

### Index / Knowledge-Base Poisoning

- Attacker-controlled content ingested into the index carries hidden instructions (indirect prompt injection; load skill `llm_prompt_injection`)
- Crafted high-similarity documents that get retrieved for many queries ("retrieval hijacking")
- Poisoned answers that exfiltrate data or push malicious links/actions

### Cross-Tenant / Access-Control Retrieval

- Retrieval not scoped by tenant/user → documents from other tenants surface in answers
- Permission filtering applied in the app but not at the vector query (or bypassable)
- Metadata filter injection: manipulate filters to widen the search scope
- Shared collections without per-document ACL enforcement

### Embedding Inversion & Leakage

- Embeddings can leak source-text information; if vectors are exposed via API, partial reconstruction is possible
- Returning raw chunks/snippets that include more than the user should see (overfetch)
- Similarity scores as an oracle to confirm presence of specific sensitive content

### Pipeline & Supply-Chain Issues

- Connectors with excessive scopes ingesting secrets/PII into a broadly-readable index
- Embedding model swapped/poisoned (supply chain; load skill `dependency_confusion`)
- Unsafe document parsers (deserialization, SSRF via URL ingestion; load skills `ssrf`, `insecure_deserialization`)

### Prompt Assembly Weaknesses

- Retrieved content concatenated without clear delimiting → easier injection
- No provenance/trust labeling so the model treats retrieved text as instructions

## Testing Methodology

1. **Map the pipeline** - Sources, connectors, vector store, filters, retrieval-to-prompt flow
2. **Tenant isolation** - As tenant A, craft queries to surface tenant B's documents
3. **Filter bypass** - Manipulate metadata filters / query params to widen retrieval scope
4. **Poisoning** - Ingest a document with hidden instructions; confirm it influences answers
5. **Retrieval hijack** - Tune content to be retrieved across unrelated queries
6. **Overfetch** - Check returned chunks for data beyond the user's authorization
7. **Embedding exposure** - If vectors/scores are API-exposed, test inversion/oracle leakage
8. **Connector scope** - Review what the ingestion connectors can read vs who can query

## Validation

1. For cross-tenant, show a query returning another tenant's content with role context documented
2. For poisoning, demonstrate ingested hidden instructions changing model output/actions
3. For overfetch, show retrieved snippets exceeding the user's permissions
4. Document the vector store, filter logic, and exact queries/documents used

## False Positives

- Retrieval correctly scoped by enforced per-document ACL/tenant filters at the vector layer
- Returned content the user is authorized to see
- Poisoning attempts that are sanitized/labeled and never acted on as instructions
- Public knowledge-base content with no confidentiality requirement
- Similarity scores that reveal nothing beyond authorized data

## Impact

- Cross-tenant/PII data leakage at scale through retrieval
- Mass indirect prompt injection via poisoned knowledge bases
- Data exfiltration and malicious actions driven by retrieved instructions
- Confidentiality loss through embedding inversion / overfetch

## Pro Tips

1. Enforce authorization at the vector query, not just in app code after retrieval
2. The index is a high-value injection target — one poisoned doc can affect many sessions
3. Delimit and trust-label retrieved content; never let it act as instructions
4. Check connector scopes — broad ingestion often pulls secrets into queryable indexes
5. Test overfetch: retrieved chunks frequently include more than the answer needs
6. Treat URL-ingestion as SSRF and document parsing as deserialization risk
7. Pair with `llm_prompt_injection` and `llm_owasp_top10` (LLM08) for full coverage

## Summary

RAG turns the retrieval layer into both a data-access control point and an injection surface. Scope retrieval by enforced per-document permissions, validate and trust-label ingested content, and treat the vector store, connectors, and parsers as security-critical components.
