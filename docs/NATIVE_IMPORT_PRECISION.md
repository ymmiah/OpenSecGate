# Native context precision: source imports

The six policy signals and their weights are unchanged; saved evidence replay retains its existing semantics. Native scans now pair an import observation with the exact package version(s) in its own snapshot lockfile.

An npm package present at several pinned versions is not treated as importing every version. A Python dotted attribute in a from-import is not assumed to be a module. If multiple pinned Python distributions share import namespaces, or a local source could shadow the module, the import remains unknown. Dynamic Python imports and possible CommonJS/dynamic JavaScript syntax are explicitly unresolved if no definite match exists. A plain static import still records its exact repository-relative source file, not runtime execution.

Unknown observations contribute zero import points. This change deliberately does not claim to resolve Python sys.path, conditional execution, module aliasing, runtime JavaScript resolution, or exploitability. A dynamically imported package can remain unknown, and comments containing apparent JavaScript dynamic syntax may conservatively leave absence unknown. No package installation, target execution, or network call is added. Native scanner coverage and fixed safety overrides stay unchanged.

The original Stage 6 research version remains byte-frozen on PR #20. This is a separate engineering candidate and requires a fresh freeze and separate research approval before held-out evaluation.

The first exact Python import statement line number per matching file is recorded from the parsed AST and validated against the reported source file list. JavaScript's pinned parser provides the module name but not a verified position; no line number is invented. The optional sites field is absent from legacy saved-report replay.
