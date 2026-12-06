# Working on HaltWitness

Keep HaltWitness a standalone Go CLI. Reuse existing code and keep application integration small. Preserve the v1 evidence contract and review the [evidence guide](docs/evidence.md) before changing audit or analysis semantics.

Keep audit intent separate from trusted authorization. Enforce destination and execution bounds at runtime, isolate concurrent attempts, and preserve explicit resource ownership. Treat operation stop and resource release as separate requirements. Infer absence only from adequately observed trusted windows. Preserve uncertainty when correlation, capture, or visibility fails.

Run the affected tests and the [verification checks](docs/verification.md). Maintain coverage strictly above 90% overall and per production package, cognitive complexity at most 15 per authored function, and duplication below 1% overall and per package. Use the existing PublicProjects quality gate and preserve its rules.

Use idiomatic Go doc comments and Python docstrings to explain contracts. Add focused comments where timing, synchronization, or security invariants need context. Keep longer explanations in the guides. Do not use comment-based analyzer suppressions. Preserve third-party legal notices and genuine generated source. Keep private evidence, credentials, and machine-specific details outside the proposed public files. Follow the [release guide](docs/release.md) for artifact verification.
