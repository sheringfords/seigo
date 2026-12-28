# Documentation Writing Rules

Seigo documentation follows five rules adapted from Simplified Technical English (ASD-STE100). Use these rules in `README.md`, `PLAYBOOK.md`, `docs/*.md`, CLI errors, and pull request descriptions. Formal computer science terms belong in `docs/rfcs/` and `spec/`.

1. **Use one word for one concept.** Use `run`, `target`, `rule`, `witness`, `receipt`, and `session` consistently. Do not switch between synonyms.
2. **Write short sentences.** Keep procedure steps under 20 words and explanations under 25 words.
3. **Use active voice.** Write "Seigo refuses the write" instead of "The write is refused by the server."
4. **Limit noun stacks to three words.** Split long technical strings into plain clauses.
5. **State facts without filler.** Do not use marketing words, vague warnings, or filler phrases. State what happens, what can fail, and what command to run next.
