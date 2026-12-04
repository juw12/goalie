# Releasing: what runs by itself

A release is one pull request. After it is merged, nothing is done by hand.

## What the pull request holds

One command writes all of it:

```
python scripts/bump_version.py 0.4.12 --title "Short headline" --change "First line." --change "Second line."
```

1. The new version in `goalie/rules.json` and `web/rules.json` (the package version is read from there).
2. An entry at the top of `web/versions.json`, and `CHANGELOG.md` made from it.
3. The version in the README examples (`uses: juw12/goalie@vX`, `rev: vX`, the sample output) and in `web/app.js`.

`python tests/run_all.py` fails if these are out of step, or if the release notes cannot be read from
`CHANGELOG.md`.

## What happens on its own

| when | what | where |
|---|---|---|
| every pull request | tests, browser parity, self-scan | `.github/workflows/ci.yml` |
| every pull request | new and gone findings against the newest version on PyPI (this repo + anthropics/skills) and the time on three 1 MB files, in the run summary; fails only when a scan takes over a minute | job "Compare with the last release", `tools/compare_release.py` |
| merge that changes `goalie/rules.json` to a version with no tag | build, clean install of the wheel, upload to PyPI, tag `vX`, GitHub release with title and notes from `CHANGELOG.md` and the uploaded wheel and source archive, then the new version is installed from PyPI on Linux, Windows and Mac and must find what the checkout finds; the release is marked "Latest" when it is the highest version, and that is read back | `.github/workflows/publish.yml`, `scripts/release_notes.py`, `scripts/latest_label.py` |
| on a timer set to every two hours, which GitHub was seen to start about once a day on these two quiet repositories | the author's GitHub profile and the portfolio card name the newest release | `building.yml` in juw12/juw12, `release-lines.yml` in juw12/projects (the card shows it at the next card sync in juw12/portfolio) |
| daily, on the author's PC | after a release: the landing page gets the newest commits and counts, the promo kit points at the new release, and the two workflows above are started at once instead of waiting for their timers; then the live pages are read back | Task Scheduler task "Goalie release follow-ups", `~/.vector/skills/hone/sync/tools/goalie_followups.py` (not in this repository) |
| Mondays | 20 known attacks against the stand-in agent | `.github/workflows/goalie-probe.yml` |
| Tuesdays | the newest version on PyPI against the source of its tag, on three systems; the requests to other lists, written into one issue; the newest tag, the release GitHub calls "Latest" and the newest version on PyPI are the same | `.github/workflows/watch.yml`, `tools/listings.py`, `scripts/latest_label.py` |
| Wednesdays | the published site in real Safari on two Macs and in an iPhone simulator | `.github/workflows/real-safari.yml` |

A scheduled run that fails opens an issue named "Scheduled check failed: ..." (or adds a comment to the open one).
A release that fails stops before the next step: no upload means no tag, and the run can be started again.
A step of the daily run on the PC that fails opens "Scheduled check failed: follow-ups on the PC" and is tried
again the next day.

First release made this way: [v0.4.11](https://github.com/juw12/goalie/releases/tag/v0.4.11), 3 Dec 2026
([the run](https://github.com/juw12/goalie/actions/runs/47115816593): upload, tag, release, then the install from
PyPI on three systems).

First release where the run set the "Latest" label and read it back:
[v0.4.12](https://github.com/juw12/goalie/releases/tag/v0.4.12), 4 Dec 2026
([the run](https://github.com/juw12/goalie/actions/runs/47299159781)). In that run the install from PyPI on Linux
failed once: the download step had the new version, the install a few seconds later was still handed the old list
of versions. Starting the failed job again passed. Since then `tools/compare_release.py` tries the install up to six
times, 20 seconds apart.

On 4 Dec 2026 the "Latest" label on GitHub was found on v0.4.8, three versions back, and nothing had reported
it. It had been right until then: two jobs that read it got v0.4.11 on 3 Dec and again early on 4 Dec. It moved
between 04:36 and 04:50 UTC that day, in the minutes when the Marketplace tick was first tried in the browser (the
save ended on GitHub's "Confirm access" page). What inside GitHub moved it was not found: 28 steps on a test
repository (new releases through `gh` and through a workflow, marking by hand, draft and pre-release switches
through the API) did not repeat it, and the browser form could not be tested. The label was put back by hand
(`gh release edit v0.4.11 --latest`). Since then the release sets it and reads it back, the Tuesday run checks it
again, and after a release page is saved in the browser `python scripts/latest_label.py --check` is run.

## What still needs a person

- The GitHub Marketplace tick, only for the list of versions on the listing. The listing itself follows a release
  without it. Measured on 4 Dec 2026 with v0.4.12, which was not ticked: six minutes after the release
  https://github.com/marketplace/actions/goalie-scan showed "v0.4.12 Latest" and the new README, and the "Use
  latest version" button gave `uses: juw12/goalie@v0.4.12` to a visitor who was not signed in. Only the "Choose a
  version" list still held v0.4.11 alone, the one release that was ticked. To add a release to that list: on its
  release page tick "Publish this Action to the GitHub Marketplace", then "Update release". GitHub offers this in
  the browser only and asks the owner to confirm who he is (passkey, phone or a mailed code) before it saves. The
  Marketplace Developer Agreement was accepted for juw12 on 4 Dec 2026 and is not asked again. First listed:
  v0.4.11 on 4 Dec 2026 (categories Security and Code Scanning Ready). After such a save,
  `python scripts/latest_label.py --check` must say the label is still on the newest version.
- A change to the PyPI publisher form, if `publish.yml` or its `pypi` environment is ever renamed.
- A test on a phone held in the hand. The simulator run uses scripted taps.
- Posts on sites outside GitHub.
