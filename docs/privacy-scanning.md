# Privacy scanning and evidence-preserving containment

Unreleased source feature. The operating pattern is: **inspect explicit scope → preserve observations → propose a scoped control → verify independently → retain rollback**. This extends Rat Trap's evidence-linked review approach to local privacy artifacts. It is not a malware verdict or an automatic cleanup tool.

## Separate the three components

| Catalog entry | Artifact indicators | Interpretation |
| --- | --- | --- |
| Umber Finch | `umber-finch` / `umber_finch` in filenames or bytes | Name/reference only; neither presence nor absence establishes historical execution. |
| Glistening Summit | `glistening_summit`, `glistening-summit`, `SendBrowserReport` | Component name or browser-report symbol. The symbol alone is a weaker lead and can occur elsewhere. |
| Sift | `s-cdn.anthropic.com`, Sift vendor domains, `__ssid` | Hostname/reference or cookie-name lead. Cookie-name matches are explicitly weak and do not establish vendor ownership. |
| Generic candidate | Canvas extraction, WebGL renderer query, audio context and transmission API symbols co-occurring in one file | Possible fingerprinting code to review. A bundled application can legitimately contain all four; no data flow or execution is inferred. |

Match tags distinguish filenames from content. Every matching file gets one record containing a source-root ID, relative path, SHA-256 of bytes read, size and source modification time. The scanner does not output surrounding payloads, cookie values, account IDs or URLs with query strings. Paths themselves can be sensitive. Indicators are intentionally modest, auditable leads. Renamed collectors, compressed/encrypted data and indicators split across files may be missed; documentation can also match.

## Run locally

Close the affected application first if practical. This reduces live-file changes but does not make the scan a full forensic acquisition. Keep output outside the checkout and outside all scanned roots. Use a private local location that is not synced or shared.

Example for macOS Claude Desktop (create the output parent yourself; use a fresh output name):

```sh
python3 run.py privacy-scan \
  --root "$HOME/Library/Application Support/Claude" \
  --root "$HOME/Library/Logs/Claude" \
  --out "$HOME/rat-trap-private-check-001" \
  --preserve-matches
```

Every root must exist. Omit nonexistent roots rather than treating a failed scan as clean. Add a separate disjoint `--root` for an app's Resources directory or a browser profile you explicitly want inspected. There is no automatic home-directory search. Symlinked roots or ancestors are refused; select the canonical path deliberately if an operating-system alias is involved. Linux/macOS POSIX filesystem APIs are required; Windows is currently unsupported.

Without `--preserve-matches`, only a private report, containment plan and manifest are written. With it, matched raw bytes are also copied to `evidence/<sha256>.bin`; duplicate content is preserved once. These are ordinary copies, not hardlinks to live files. Full profiles, extended attributes, SQLite journals and original app bundles need separate preservation when relevant. The manifest covers the report, plan and all successfully preserved blobs; it is not a signature or trusted timestamp.

The output directory must not already exist. Source files, installed hooks, recording permission, protected logs, keys and host settings are not changed. Access times may change as a side effect of reads. Do not place any export in a public issue, pull request or repository. Ignore rules are only a secondary guard, not a secret scanner.

## Coverage and stopping

Defaults: 16 MiB per file, 256 MiB total bytes read, 10,000 file entries, 10,000 traversed directories and depth 64. CLI flags can lower limits or raise them up to 64 MiB/file, 1 GiB total and 100,000 file entries/directories. The scanner holds at most one file payload in memory, plus bounded finding records; directory listings are supplied by the filesystem walk.

| Result | CLI exit | Meaning |
| --- | --- | --- |
| `complete` | 0 | Traversal completed within selected scope and limits. No assurance of absence. |
| `complete_with_gaps` | 2 | Oversize files, symlinks or special files were skipped; counts are in coverage. |
| `stopped` | 2 | First unexpected read/traversal/change error, depth limit or aggregate budget stopped the scan. Partial findings and prior copies remain. No retry. |
| Command/export failure | 1 | Invalid arguments, existing output or inability to finish writing output. Any partial directory remains for inspection. |

Budget stops and errors prevent further roots from being scanned. Source byte limits apply even to nonmatching files. Metadata-only skips do not certify content. Live caches may change and stop a scan; do not repeatedly rerun to obtain a clean-looking result. Preserve the first result and investigate. Write failures can prevent the final report or manifest; never assume an output directory is complete merely because it exists.

## Amelioration

`python3 run.py privacy-plan` prints the same manual plan included in each export. Applying controls is intentionally separate from observation so old evidence is not erased and remedies do not exceed the evidence.

1. Preserve relevant profiles, logs and builds privately. Record scope, time, application version and gaps. A matched-file export alone is not a complete backup.
2. For Umber Finch and Glistening Summit, keep affected sessions closed or use an existing outbound firewall while determining actual endpoints. Denying all app egress also prevents normal cloud operation; a running process may still collect locally. No speculative component-specific endpoint rule is supplied. Preserve installed code before an update replaces it.
3. For the Sift hostname shown in the catalog, a supported browser blocker can use `||s-cdn.anthropic.com^`. Record the old rules first. Remove only the new rule to roll back. This covers one hostname in that browser, not the other two collectors or native app traffic. It may affect fraud checks or login.
4. Claude Code's documented optional-traffic environment settings are a separate control: `DISABLE_TELEMETRY=1`, `DISABLE_ERROR_REPORTING=1`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`. Apply to a chosen launching environment and retain previous values for rollback. They do not control Desktop/browser components, stop normal prompt transmission or guarantee zero egress. Nonessential-traffic opt-out can affect auto-updates and Remote Control.
5. Independently inspect network activity before and after one deliberate change. Stop on unexpected behavior. A cached URL, cookie or HTTP status alone cannot establish report contents, execution history or downstream retention. Do not label the component remediated based on a static rescan.

For continued cloud-agent work, use a dedicated workspace containing approved task packets, with only the necessary filesystem and connector permissions. Keep the vault and private scan exports outside that workspace. Synthetic test inputs can be used in an isolated test profile; telemetry falsification is not a supported containment mechanism.

## Source provenance and extending the pattern

Catalog version `2026-12-31.1` was reviewed against these public sources on December 31, 2026. Source statements are attributed claims; they do not determine what happened on an individual device.

- [Anthropic's fraud-prevention test notice](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude): vendor statement about the Desktop test, scope and removal. It is not evidence that all three components are disabled.
- [Anthropic subprocessors](https://trust.anthropic.com/subprocessors): identifies Sift as a fraud/abuse detection subprocessor; does not enumerate an individual user's payload.
- [Independent artifact checker](https://github.com/LayoutXML/Umber-Finch-check): reference for component names and artifact interpretation. No third-party checker code is executed or vendored by this feature.
- [Claude Code data usage](https://code.claude.com/docs/en/data-usage): scope of optional-traffic controls and normal cloud data flow.
- [Brave custom-filter documentation](https://support.brave.app/hc/en-us/articles/6449369961741-How-do-I-manage-adblock-filters-in-Brave): browser filter configuration; not validation of a specific collector endpoint.

New catalog entries belong in `agent_audit/privacy.py` with a dated catalog version, attribution, component-specific limits and synthetic positive/negative fixtures. Avoid classifying generic analytics names as confirmed transmission. Keep behavioral candidates separate from vendor attribution. Remediation actions need their own evidence, exact scope, rollback and independent verification; automatic application would require a separately reviewed authority model.

Run tests with `python3 -m unittest discover -s tests -v`. Privacy fixtures use synthetic files only and do not inspect the test operator's browser or modify host settings.
