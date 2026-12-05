"""Build the five deliverable PDFs from docs/deliverables/*/REPORT.md (single source of truth).

    python docs/latex/build.py              # Markdown -> build/*.tex -> out/*.pdf
    python docs/latex/build.py --tex-only   # only generate the .tex files (e.g. to upload to Overleaf)
    python docs/latex/build.py --diagrams   # also re-render ```mermaid blocks to figures/*.pdf

Compiles with a local latexmk when installed, otherwise inside the texlive/texlive Docker image.
Only the Markdown subset used by the reports is supported: headings, paragraphs, bold/italic/code,
links, pipe tables, nested lists, block quotes, code fences and <!-- author: X; reviewer: Y --> markers.
"""

import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCES = ROOT / "docs" / "deliverables"
BUILD, OUT, FIGURES = HERE / "build", HERE / "out", HERE / "figures"
OVERLEAF = HERE / "overleaf"
TEX_IMAGE = "texlive/texlive:latest-medium"
MERMAID_IMAGE = "minlag/mermaid-cli:11.4.2"

SPECIAL = {"\\": r"\textbackslash{}", "&": r"\&", "%": r"\%", "$": r"\$", "#": r"\#", "_": r"\_",
           "{": r"\{", "}": r"\}", "~": r"\textasciitilde{}", "^": r"\textasciicircum{}"}
INLINE = re.compile(r"`([^`]+)`|\[([^\]]+)\]\(([^)\s]+)\)|\*\*(.+?)\*\*|(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])")
LIST_ITEM = re.compile(r"^(\s*)([-*]|\d+\.)\s+(.*)$")
NUMBERING = re.compile(r"^\d+(\.\d+)*\.?\s+")
AUTHORS = re.compile(r"<!--\s*author:\s*(.*?);\s*reviewer:\s*(.*?)\s*-->")


def escape(text):
    return "".join(SPECIAL.get(ch, ch) for ch in text)


def escape_code(text):
    # Allow line breaks inside long paths and identifiers.
    return re.sub(r"([/_.\-])", r"\1\\allowbreak{}", escape(text).replace(r"\_", "_")).replace("_", r"\_")


def escape_prose(text):
    # Keep slash-separated terms readable in narrow table columns.
    return escape(text).replace("/", r"/\allowbreak{}")


def inline(text, source):
    parts, last = [], 0
    for match in INLINE.finditer(text):
        parts.append(escape_prose(text[last:match.start()]))
        code, label, target, bold, italic = match.groups()
        if code is not None:
            parts.append(r"\texttt{" + escape_code(code) + "}")
        elif label is not None:
            parts.append(link(label, target, source))
        elif bold is not None:
            parts.append(r"\textbf{" + inline(bold, source) + "}")
        else:
            parts.append(r"\emph{" + inline(italic, source) + "}")
        last = match.end()
    parts.append(escape_prose(text[last:]))
    return "".join(parts)


def slug(heading):
    """GitHub-style anchor of a heading, kept ASCII so it is also a safe LaTeX label."""
    text = re.sub(r"[^a-z0-9 _-]", "", heading.strip().lower().encode("ascii", "ignore").decode())
    return text.replace(" ", "-")


def link(label, target, source):
    text = inline(label, source)
    if re.match(r"https?://", target):
        return r"\href{" + target.replace("%", r"\%").replace("#", r"\#") + "}{" + text + "}"
    if target.startswith("#"):  # a heading of the same report
        return r"\hyperref[" + re.sub(r"[^a-z0-9_-]", "", target[1:]) + "]{" + text + "}"
    path = (source.parent / target.split("#")[0]).resolve()
    try:
        shown = path.relative_to(ROOT).as_posix()
    except ValueError:
        return text
    return text + r"\footnote{Repository file: \texttt{" + escape_code(shown) + "}}"


def split_row(line):
    cells = re.split(r"(?<!\\)\|", line.strip().strip("|"))
    return [cell.strip().replace(r"\|", "|") for cell in cells]


def table(lines, source):
    header, rows = split_row(lines[0]), [split_row(line) for line in lines[2:]]
    count = len(header)
    rows = [(row + [""] * count)[:count] for row in rows]
    # Tables whose cells are paragraphs read badly in narrow columns. The same rule applies to every
    # report: a compact summary table (first column plus the short columns), then one card per row
    # with the long columns as labelled fields.
    def visible(text):
        return re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    prose = sum(len(visible("".join(row[1:]))) for row in rows) / max(1, len(rows))
    if count >= 3 and prose > 220:
        short = [i for i in range(1, count)
                 if sum(len(visible(r[i])) for r in rows) / max(1, len(rows)) < 40]
        out = []
        if short:
            summary = [[header[0]] + [header[i] for i in short]] + [[r[0]] + [r[i] for i in short] for r in rows]
            md = ["| " + " | ".join(summary[0]) + " |", "|" + " --- |" * len(summary[0])]
            md += ["| " + " | ".join(c.replace("|", r"\|") for c in r) + " |" for r in summary[1:]]
            out += table(md, source)
        for row in rows:
            out.append(r"\begin{ssicard}{" + inline(row[0], source) + "}")
            out += [r"\cardfield{" + inline(header[i], source) + "}{" + inline(row[i], source) + "}"
                    for i in range(1, count) if i not in short and row[i].strip()]
            out.append(r"\end{ssicard}")
        return out
    # Each column gets at least the width of its longest word (about 0.0105 of the line per character
    # in \footnotesize), and the remaining width is shared in proportion to the average amount of text
    # per cell, so prose columns get room and short code/ID columns stay narrow.
    usable = 0.975 - count * 0.018
    floors, weights = [], []
    for i in range(count):
        cells = [re.sub(r"[`*]", "", r[i]) for r in [header] + rows]
        longest_word = max((len(w) for c in cells for w in c.split()), default=1)
        floors.append(min(0.25, 0.0105 * longest_word + 0.008))
        body_cells = [re.sub(r"[`*]", "", r[i]) for r in rows] or cells
        weights.append(max(4.0, sum(len(c) for c in body_cells) / len(body_cells)))
    spare = max(0.0, usable - sum(floors))
    shares = [spare * w / sum(weights) for w in weights]
    widths = [floor + share for floor, share in zip(floors, shares)]
    scale = usable / sum(widths)
    spec = "".join(r">{\raggedright\arraybackslash}p{%.3f\linewidth}" % (w * scale) for w in widths)
    head = " & ".join(r"\tableheader{" + inline(cell, source) + "}" for cell in header)
    out = [r"{\footnotesize", r"\begin{longtable}{" + spec + "}"]
    if any(cell.strip() for cell in header):
        out += [r"\tablestart", head + r" \\", r"\tablemid", r"\endhead"]
    else:  # header-less key/value sheet, such as the scenario sheets of Deliverable 2
        out.append(r"\toprule")
    out += [" & ".join(inline(cell, source) for cell in row) + r" \\" for row in rows]
    return out + [r"\tableend", r"\end{longtable}}"]


def lists(lines, source):
    out, stack = [], []
    for line in lines:
        match = LIST_ITEM.match(line)
        if not match:  # continuation of the previous item
            out[-1] += " " + inline(line.strip(), source)
            continue
        indent, marker, text = len(match.group(1).expandtabs(4)), match.group(2), match.group(3)
        kind = "enumerate" if marker[0].isdigit() else "itemize"
        while stack and indent < stack[-1][0]:
            out.append(r"\end{" + stack.pop()[1] + "}")
        if not stack or indent > stack[-1][0]:
            stack.append((indent, kind))
            out.append(r"\begin{" + kind + "}")
        out.append(r"\item " + inline(text, source))
    while stack:
        out.append(r"\end{" + stack.pop()[1] + "}")
    return out


def code_block(language, body, stem, counter):
    if language == "mermaid":
        counter[0] += 1
        figure = FIGURES / f"{stem}-{counter[0]}.pdf"
        caption = next((l.strip()[len("%% caption:"):].strip() for l in body
                        if l.strip().startswith("%% caption:")), None)
        if figure.exists():
            out = [r"\begin{center}", r"\includegraphics[width=\linewidth,height=0.45\textheight,keepaspectratio]"
                   r"{" + figure.relative_to(HERE).as_posix() + "}"]
            if caption:
                out.append(r"\captionof{figure}{" + escape_prose(caption) + "}")
            return out + [r"\end{center}"]
        print(f"  note: {figure.name} missing; run with --diagrams to render it (source shown instead)")
    return [r"\begin{lstlisting}"] + body + [r"\end{lstlisting}"]


def image(caption, target, source):
    """A Markdown image on its own line becomes a numbered, captioned figure (copied into figures/)."""
    src = (source.parent / target).resolve()
    dest = FIGURES / ("shot-" + src.parent.name + "-" + src.name)
    if not dest.exists() or dest.stat().st_mtime < src.stat().st_mtime:
        shutil.copy(src, dest)
    return [r"\begin{center}", r"\includegraphics[width=0.82\linewidth,height=0.36\textheight,keepaspectratio]"
            r"{" + dest.relative_to(HERE).as_posix() + "}", r"\captionof{figure}{" + inline(caption, source) + "}",
            r"\end{center}"]


def convert(markdown, source, stem):
    lines = markdown.splitlines()
    title, meta, ai, body, counter, i = "", [], "", [], [0], 0
    while i < len(lines) and not lines[i].startswith("## "):  # title block
        line = lines[i].strip()
        if line.startswith("# "):
            title = re.sub(r"^Deliverable \d+\s*[—–-]\s*", "", line[2:])
        elif m := re.match(r"^\*\*(.+?):\*\*\s*(.*)$", line):
            if m.group(1).lower().startswith("ai usage declaration"):
                ai = m.group(2)
            else:
                meta.append((m.group(1), m.group(2)))
        elif line:
            body.append(inline(line, source))
        i += 1
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
        elif stripped.startswith("```"):
            language, block = stripped[3:].strip(), []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                block.append(lines[i])
                i += 1
            body += code_block(language, block, stem, counter)
            i += 1
        elif m := re.match(r"^(#{2,4})\s+(.*)$", stripped):
            command = {2: "section", 3: "subsection", 4: "subsubsection"}[len(m.group(1))]
            if command == "section" and (a := re.match(r"^Appendix\s+[A-Z]\.?\s+(.*)$", m.group(2))):
                if r"\appendix" not in body:
                    body.append(r"\appendix")
                body.append(r"\section{" + inline(a.group(1), source) + "}")
                i += 1
                continue
            if command == "section" and m.group(2) in ("List of Abbreviations", "References"):
                # Front/back matter: unnumbered, but listed in the contents.
                heading = inline(m.group(2), source)
                body.append(r"\section*{" + heading + r"}\addcontentsline{toc}{section}{" + heading + "}")
                i += 1
                continue
            body.append("\\" + command + "{" + inline(NUMBERING.sub("", m.group(2)), source) + r"}\label{"
                        + slug(m.group(2)) + "}")
            i += 1
        elif m := AUTHORS.match(stripped):
            body.append(r"\sectionauthors{" + escape(m.group(1)) + "}{" + escape(m.group(2)) + "}")
            i += 1
        elif stripped.startswith("<!--"):
            while i < len(lines) and "-->" not in lines[i]:
                i += 1
            i += 1
        elif stripped.startswith("|"):
            block = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                block.append(lines[i])
                i += 1
            body += table(block, source)
        elif LIST_ITEM.match(line):
            block = []
            while i < len(lines) and lines[i].strip() and (LIST_ITEM.match(lines[i]) or lines[i][:1].isspace()):
                block.append(lines[i])
                i += 1
            body += lists(block, source)
        elif stripped.startswith(">"):
            block = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                block.append(lines[i].strip()[1:].strip())
                i += 1
            body.append(r"\ssiquote{" + inline(" ".join(block), source) + "}")
        elif m := re.fullmatch(r"!\[(.*)\]\((\S+)\)", stripped):
            body += image(m.group(1), m.group(2), source)
            i += 1
        elif re.fullmatch(r"-{3,}|\*{3,}", stripped):
            body.append(r"\par\noindent\rule{\linewidth}{0.4pt}")
            i += 1
        else:
            block = []
            while i < len(lines) and lines[i].strip() and not re.match(r"^(#{1,4}\s|\||```|>|<!--)", lines[i].strip()) \
                    and not LIST_ITEM.match(lines[i]):
                text = inline(lines[i].strip(), source)
                block.append(text + (r" \\" if lines[i].endswith("  ") else ""))
                i += 1
            if block and block[-1].endswith(r" \\"):
                block[-1] = block[-1][:-3]
            body.append("\n".join(block))
        body.append("")
    number = int(stem.split("-")[0])
    head = [r"\documentclass{ssi-report}", r"\deliverable{%d}{%s}" % (number, inline(title, source))]
    head += [r"\metaitem{%s}{%s}" % (inline(k, source), inline(v, source)) for k, v in meta]
    if ai:
        ai = re.sub(r"\s*\(\[[^\]]+\]\([^)]+\)\)|\[([^\]]+)\]\([^)]+\)", lambda m: m.group(1) or "", ai)
        head.append(r"\aideclaration{" + inline(ai, source) + "}")  # plain text: no footnotes in the box
    return "\n".join(head + [r"\begin{document}", r"\makereporttitle", ""] + body + [r"\end{document}", ""])


def docker_path(path):
    return str(path)


def render_diagrams():
    FIGURES.mkdir(exist_ok=True)
    for report in sorted(SOURCES.glob("*/REPORT.md")):
        blocks = re.findall(r"```mermaid\n(.*?)```", report.read_text(encoding="utf-8").replace("\r\n", "\n"), re.S)
        for index, block in enumerate(blocks, start=1):
            name = f"{report.parent.name}-{index}"
            # ';' ends a Mermaid statement; keep it as text inside messages.
            (FIGURES / f"{name}.mmd").write_text(block.replace(";", "#59;"), encoding="utf-8")
            subprocess.run(["docker", "run", "--rm", "-v", f"{docker_path(FIGURES)}:/data", MERMAID_IMAGE,
                            "-i", f"/data/{name}.mmd", "-o", f"/data/{name}.pdf", "--pdfFit"], check=True)
            (FIGURES / f"{name}.mmd").unlink()
            print(f"  rendered figures/{name}.pdf")


def compile_all(stems):
    OUT.mkdir(exist_ok=True)
    latexmk = ["latexmk", "-pdf", "-interaction=nonstopmode", "-halt-on-error", "-quiet"]
    for stem in stems:
        if shutil.which("latexmk"):
            command = latexmk + [f"{stem}.tex"]
            result = subprocess.run(command, cwd=BUILD, env={**__import__("os").environ, "TEXINPUTS": f"{HERE}//:"},
                                    capture_output=True, text=True)
        else:
            command = ["docker", "run", "--rm", "-v", f"{docker_path(HERE)}:/work", "-w", "/work/build",
                       "-e", "TEXINPUTS=/work//:", TEX_IMAGE] + latexmk + [f"{stem}.tex"]
            result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if result.returncode:
            log = BUILD / f"{stem}.log"
            errors = [line for line in log.read_text(errors="replace").splitlines() if line.startswith("!")] if log.exists() else []
            raise SystemExit(f"FAILED {stem}: " + ("; ".join(errors[:3]) or result.stdout[-800:]))
        shutil.copy(BUILD / f"{stem}.pdf", OUT / f"{stem}.pdf")
        print(f"  out/{stem}.pdf")


def overleaf(texts):
    """Self-contained Overleaf project: the five .tex files, the class and figures/, plus a zip of it."""
    if OVERLEAF.exists():
        shutil.rmtree(OVERLEAF)
    (OVERLEAF / "figures").mkdir(parents=True)
    for stem, tex in texts.items():
        (OVERLEAF / f"{stem}.tex").write_text(tex, encoding="utf-8")
    shutil.copy(HERE / "ssi-report.cls", OVERLEAF / "ssi-report.cls")
    for figure in FIGURES.iterdir():
        if figure.suffix in {".pdf", ".png", ".jpg"}:
            shutil.copy(figure, OVERLEAF / "figures" / figure.name)
    (OVERLEAF / "README.txt").write_text(
        "Overleaf project for the five Perdeu-se na Cloud deliverables (generated by docs/latex/build.py).\n\n"
        "1. Overleaf > New Project > Upload Project > choose overleaf.zip.\n"
        "2. Menu > Settings: Compiler = pdfLaTeX, Main document = the report to compile (e.g. 03-security-mechanisms.tex).\n"
        "3. Recompile. Switch the main document to build another report.\n\n"
        "Edits made in Overleaf are not copied back: change docs/deliverables/*/REPORT.md and regenerate,\n"
        "or tell the team which text you changed.\n", encoding="utf-8")
    archive = shutil.make_archive(str(HERE / "overleaf"), "zip", OVERLEAF)
    print(f"  {Path(archive).relative_to(HERE).as_posix()} (and overleaf/)")


def main(argv):
    if "--diagrams" in argv:
        render_diagrams()
    BUILD.mkdir(exist_ok=True)
    stems, texts = [], {}
    for report in sorted(SOURCES.glob("[0-9][0-9]-*/REPORT.md")):
        stem = report.parent.name
        tex = convert(report.read_text(encoding="utf-8"), report, stem)
        texts[stem] = tex
        (BUILD / f"{stem}.tex").write_text(tex.replace("figures/", "../figures/"), encoding="utf-8")
        stems.append(stem)
        print(f"  build/{stem}.tex")
    overleaf(texts)
    if "--tex-only" not in argv:
        compile_all(stems)


if __name__ == "__main__":
    main(sys.argv[1:])
