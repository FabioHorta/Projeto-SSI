# LaTeX build of the five deliverables

The Markdown reports in `docs/deliverables/*/REPORT.md` stay the single source. This folder turns them into
the PDFs to submit (the assignment prefers LaTeX).

```
python docs/latex/build.py              # build/*.tex and out/*.pdf
python docs/latex/build.py --tex-only   # only the .tex (e.g. to upload to Overleaf with ssi-report.cls and figures/)
python docs/latex/build.py --diagrams   # re-render the ```mermaid blocks into figures/*.pdf (Docker)
```

It compiles with a local `latexmk` when installed, otherwise inside the `texlive/texlive:latest-medium` Docker image.

## Overleaf

Every build also refreshes the staging directory `build/overleaf/` and the submission archive `overleaf.zip`: the five `.tex` files, `ssi-report.cls` and `figures/`,
self-contained. In Overleaf: **New Project → Upload Project → `overleaf.zip`**, then **Menu → Settings**:
Compiler = pdfLaTeX, Main document = the report to build. Edits made in Overleaf are not copied back; the
Markdown stays the source, so regenerate after changing it.

## For whoever writes a section

- Write in the Markdown report as usual: headings, paragraphs, **bold**, *italic*, `code`, links, tables, lists.
- Put the author and reviewer right after the section heading, as the team's role split requires:

  ```
  ## 3. Cryptographic design
  <!-- author: Alessandra; reviewer: Matilde -->
  ```

  It is printed under the heading as "Written by: Alessandra   Reviewed by: Matilde".
- The `**AI usage declaration:**` line at the top of each report goes into a box on the title page
  (report 5 has none: the assignment exempts deliverable (v)).
- Links to repository files become footnotes with the file path; `https://` links stay clickable.

Layout (title page, fonts, header) lives in `ssi-report.cls`; change it there, never in the generated files.
