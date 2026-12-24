# ADR-0020: The path in a fingerprint starts at the project root

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | Aggregation layer owner |
| Issue | #240 |
| Affects | `codekavach.core.models.fingerprint`, the `aggregate` stage, baselines, suppressions, `diff`, the delta report, GitHub issue sync |

## Context and problem statement

A fingerprint contains the path of the file. The analysers know only the directory they scan, so the path started there: a scan of the project and a scan of `services/pay` gave one defect two fingerprints. A baseline made from one scan did not cover the other, and the issue sync opened a second issue.

## Decision drivers

- One defect has one fingerprint, whichever directory of the project is scanned.
- Baselines and issues that exist keep matching.
- A finding must never be hidden because another file holds the same code.

## Considered options

1. Start at the top of the git repository. A project with its own `codekavach.toml` inside a larger repository would get other fingerprints in a checkout without `.git` (an export, a container that mounts one directory), and its baseline would stop matching there.
2. Start at the project root: the directory of `codekavach.toml`, else the top of the repository. The baseline, the suppressions and the stored scans already belong to that directory.
3. Leave the path out. Files with the same code would share a fingerprint, and one accepted finding would hide the others.

## Decision outcome

Option 2.

1. An analyser computes the fingerprint for the path it knows and keeps the other inputs in `Candidate.fingerprint_basis`. The aggregate stage puts the scanned directory in front of the path and computes the fingerprint again. It does so after the caches, which are shared between scans of different directories.
2. A clone, an unpacked archive and an upload to the server are projects of their own, so their paths start at their own top. Their fingerprints do not change.
3. A finding carries `earlier_fingerprints`: what a scan of each directory above its file would have called it before. A baseline entry, a stored scan or an issue that holds one of them is recognised only when it also names the same file.
4. New baseline entries carry `path_from: project`. An entry without it was written by an older version.
5. The aggregate stage is never served from the stage cache, because it reads the baseline, the suppressions and the environment, which are not declared inputs. A cached result ignored a baseline created since the last scan.

### Consequences (positive, negative, neutral)

- Positive: baselines, comparisons and issue sync work across scans of different directories, and existing files and issues need no migration.
- Negative: a project inside a larger project has its own root, so scanning it alone and scanning the outer project still give different fingerprints.
- Negative: an engine plugin that computes a fingerprint without a basis keeps one that holds for the scanned directory only.
- Neutral: the first scan after the upgrade analyses every file again, because cached candidates have no basis.
