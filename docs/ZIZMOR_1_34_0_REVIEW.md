# zizmor 1.34.0 pin review - 30 December 2026

The upstream readiness job flagged a new release after every 1.33.1 adapter
test succeeded. Official immutable release notes: https://github.com/zizmorcore/zizmor/releases/tag/v1.34.0.
The new weak-key-generation audit, cache-flag deprecation and reporting fixes
can change coverage; original replay fixtures and the 201-file research
candidate remain pinned to their original versions, not silently rewritten.
The official release API supplied archive SHA-256
00033f081cb32597a3b65c1eb127d463fa2ea3a568ff3f0c0a0b7eeb4c0fed50.
The downloaded single ELF executable had SHA-256
88ff447b263e8df996edf41624405962d113aac9cb594599af6ee85c3012ae5b.
The isolated new-binary check passed positive, clean, missing-input,
malformed-input and strict mixed-input cases, retaining the previously
expected exact finding IDs and line ranges. The source-workflow check had
five low self-repository observations and no medium/high observations.
The current deployment candidate now uses this reviewed pin; it requires
a final full suite and native replay on the exact candidate before hosted
acceptance. Historical source documents and scanner fixtures are unchanged.
