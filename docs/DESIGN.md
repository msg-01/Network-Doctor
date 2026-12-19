# SMB Doctor - design notes (3.0.4)

## The idea
The tool answers one question: **where does the path from the phone to the shared folder break?** So the one memorable thing on the page is the **path**: five stages - Network, Firewall, Sharing service, Sign-in, Folder - drawn as a line with a node on each stage. The first failing stage is red; the line after it is dashed ("the request never gets there"). Everything else is kept quiet so that picture is the thing people remember.

The reader: a person who is not technical, often reading in a second language, who wants to know what is wrong and what to press. So: plain words, large readable type, one clear action per screen.

## Palette (light theme only)
| Token | Value | Use |
|---|---|---|
| `--paper` | `#f2f5f4` | page background (cool grey-green, not cream) |
| `--sheet` | `#ffffff` | cards, header |
| `--ink` | `#13242b` | headings, strong text |
| `--tx` | `#22343a` | body text |
| `--mut` | `#4d5f66` | secondary text (6.1:1 on paper) |
| `--line` / `--line2` | `#d5dfdd` / `#bccac7` | hairlines, inactive path |
| `--brand` | `#0f3a47` | petrol: primary buttons, active tab, path line |
| `--ok` / `--warn` / `--bad` / `--inf` | `#1f7a4d` / `#8f5b00` (node `#c98200`) / `#b42318` / `#1f5f9e` | status, each with a tint (`--okb` ...) for chips |

Every text colour pair was calculated: 4.76:1 or better (most are 5.2 to 14.6). Re-check with a calculator when a colour changes.

## Type
One family: **Atkinson Hyperlegible** (400 and 700), made by the Braille Institute for easy reading; SIL Open Font License (`static/fonts/OFL.txt`). It is served by the program itself (`/fonts/...`), because the page must load nothing from the internet (the content-security policy forbids it; a test checks it). Numbers and addresses that must be copied use the system monospace font. Zeros have a slash: that is the font's way to tell 0 from O.

## Layout
Header with the brand, the seven pages as tabs (underline = current page) and which computer this is; content in one column, at most 1040 px. Cards are flat: a thin line, no shadow. At 900 px and below the tabs scroll sideways and keep their words; at 680 px the path turns vertical.

## Components
- **Path** (`PATH(d, mode)` in `index.html`): `idle` (hero, grey), `run` (the nodes light one after another while the check runs), `result` (status per stage). A stage takes the worst severity of the findings that belong to it (`stageOf(id)` maps a finding id to a stage); a stage with no finding counts as fine if it was really checked. Select a stage to scroll to its finding (`data-fid`).
- **Strip** (Devices): one line of facts above the cards.
- **Phone card** (Folders): `.pform` - the same fields in the same order as the Samsung My Files form; the best address is tagged; problems that would stop the phone are a red band on top.
- **Needs full access** card: shown instead of an empty list whenever the program was not allowed to look.
- **Chips** say who can open a folder in words, never just a colour.

## Rules
1. No external fonts, scripts or images. 2. Contrast at least 4.5:1. 3. `prefers-reduced-motion` switches all animation off. 4. State is never shown by colour alone (icon or words too). 5. Keep the label of every nav link readable (`title` + `aria-label`).

## Screenshots and website
`04-dev-tooling/screenshots` (in the handoff) has `mock.js` (demo data), `shoot.mjs` (takes all screenshots in a headless browser) and `hero.mjs` (the README picture and the website previews). The website is `docs/index.html`; see `docs/RELEASING.md` to publish it.
