% Shared class for the five "Perdeu-se na Cloud" deliverables (SSI, UBI, 2026/27).
% Generated documents (build/*.tex) only call the macros below; edit layout here, content in the Markdown reports.
\NeedsTeXFormat{LaTeX2e}
\ProvidesClass{ssi-report}[2026/11/30 Perdeu-se na Cloud deliverable]
\LoadClass[11pt,a4paper]{article}

% ---- Fonts: Charter for text, Helvetica for headings, Latin Modern for code ----
\RequirePackage[T1]{fontenc}
\RequirePackage[utf8]{inputenc}
\RequirePackage{lmodern}
\RequirePackage{charter}
\RequirePackage[scaled=0.92]{helvet}
\RequirePackage[english]{babel}
\RequirePackage[a4paper,top=2.6cm,bottom=2.6cm,left=2.5cm,right=2.5cm,headheight=15pt]{geometry}
\RequirePackage{microtype}
\RequirePackage{amssymb}
\RequirePackage{graphicx}
\graphicspath{{../figures/}{figures/}}
\RequirePackage[table]{xcolor}
\RequirePackage{booktabs}
\RequirePackage{longtable}
\RequirePackage{array}
\RequirePackage{enumitem}
\RequirePackage{fancyhdr}
\RequirePackage{listings}
\RequirePackage{tikz}
\RequirePackage{hyperref}

% Characters used in the Markdown that pdflatex does not map by itself.
\DeclareUnicodeCharacter{2264}{\ensuremath{\leq}}
\DeclareUnicodeCharacter{2265}{\ensuremath{\geq}}
\DeclareUnicodeCharacter{2192}{\ensuremath{\rightarrow}}
\DeclareUnicodeCharacter{2190}{\ensuremath{\leftarrow}}
\DeclareUnicodeCharacter{2212}{\ensuremath{-}}
\DeclareUnicodeCharacter{2713}{\ensuremath{\checkmark}}

% ---- Palette (UBI navy) ----
\definecolor{ssiaccent}{RGB}{28,45,82}
\definecolor{ssisoft}{RGB}{232,237,245}
\definecolor{ssirow}{RGB}{246,248,251}
\definecolor{ssigrey}{RGB}{100,108,120}
\hypersetup{colorlinks=true,linkcolor=ssiaccent,urlcolor=ssiaccent,citecolor=ssiaccent,
            pdfauthor={Perdeu-se na Cloud team},pdfcreator={docs/latex/build.py}}

% ---- Paragraphs, lists, tables, code ----
\setlength{\parindent}{0pt}
\setlength{\parskip}{0.6em}
\linespread{1.08}
\setlist{itemsep=0.2em,topsep=0.35em,leftmargin=1.4em}
\setlist[itemize]{label=\textcolor{ssiaccent}{\small$\blacktriangleright$}}
\setlist[enumerate]{label=\textcolor{ssiaccent}{\sffamily\bfseries\arabic*.}}
\renewcommand{\arraystretch}{1.35}
\setlength{\LTpre}{0.8em}
\setlength{\LTpost}{0.8em}
\arrayrulecolor{ssiaccent!60}
\lstset{basicstyle=\ttfamily\footnotesize,breaklines=true,columns=fullflexible,frame=l,framerule=2pt,
        rulecolor=\color{ssiaccent},backgroundcolor=\color{ssirow},keepspaces=true,xleftmargin=6pt,
        framexleftmargin=6pt,aboveskip=0.8em,belowskip=0.8em}
\newcommand{\tableheader}[1]{\textcolor{white}{\sffamily\bfseries\small #1}}

% ---- Headings (sans serif, navy) ----
\renewcommand{\section}{\@startsection{section}{1}{\z@}{-2.2ex \@plus -1ex \@minus -.2ex}{1.1ex}%
  {\color{ssiaccent}\sffamily\Large\bfseries}}
\renewcommand{\subsection}{\@startsection{subsection}{2}{\z@}{-1.8ex \@plus -1ex \@minus -.2ex}{0.6ex}%
  {\color{ssiaccent}\sffamily\large\bfseries}}
\renewcommand{\subsubsection}{\@startsection{subsubsection}{3}{\z@}{-1.5ex \@plus -1ex \@minus -.2ex}{0.4ex}%
  {\color{ssiaccent}\sffamily\normalsize\bfseries}}
\renewcommand{\@seccntformat}[1]{\csname the#1\endcsname\hspace{0.7em}}

% Block quotes: tinted box with an accent bar (the generator emits \ssiquote{...}).
\newcommand{\ssiquote}[1]{\par\smallskip\noindent\begin{tikzpicture}
  \node[fill=ssisoft,inner xsep=10pt,inner ysep=7pt,text width=\linewidth-20pt,align=left,font=\small\itshape](q){#1};
  \draw[ssiaccent,line width=2.5pt](q.north west)--(q.south west);\end{tikzpicture}\par\smallskip}

% ---- Metadata set by the generated file ----
\newcommand{\ssi@number}{}
\newcommand{\ssi@title}{}
\newcommand{\ssi@meta}{}
\newcommand{\ssi@ai}{}
\newcommand{\deliverable}[2]{\renewcommand{\ssi@number}{#1}\renewcommand{\ssi@title}{#2}%
  \hypersetup{pdftitle={Deliverable #1 - #2}}}
\newcommand{\metaitem}[2]{\g@addto@macro\ssi@meta{\textcolor{ssiaccent}{\sffamily\bfseries #1} & #2\\}}
\newcommand{\aideclaration}[1]{\renewcommand{\ssi@ai}{#1}}

% Who wrote / reviewed a section (required by the team's role split; see docs/latex/README.md).
\newcommand{\sectionauthors}[2]{%
  {\sffamily\footnotesize\color{ssigrey}Written by \textbf{#1}\quad\textbar\quad Reviewed by \textbf{#2}\par}}

\newcommand{\ssi@band}[1]{% full-width navy band
  \noindent\makebox[\linewidth]{\colorbox{ssiaccent}{\begin{minipage}{\dimexpr\paperwidth-2\fboxsep\relax}
    \centering\vspace{0.9cm}#1\vspace{0.9cm}\end{minipage}}}}

\newcommand{\makereporttitle}{%
  \begin{titlepage}
    \newgeometry{top=1.6cm,bottom=1.8cm,left=2.5cm,right=2.5cm}
    \noindent\includegraphics[height=2.4cm]{logo-ubi}\hfill\includegraphics[height=2.4cm]{logo-di}\par
    \vspace{1.6cm}
    {\centering\sffamily\color{ssigrey}\small\MakeUppercase{Computer Systems Security}\quad\textbar\quad
     2026/27\par}
    \vspace{0.6cm}
    \ssi@band{%
      {\color{white!75!ssiaccent}\sffamily\large\MakeUppercase{Perdeu-se na Cloud}\par}
      \vspace{0.5cm}
      {\color{white}\sffamily\normalsize Deliverable \ssi@number\par}
      \vspace{0.25cm}
      {\color{white}\sffamily\huge\bfseries \ssi@title\par}}
    \vspace{1.2cm}
    {\raggedright\small
     \begin{tabular}{@{}p{0.2\linewidth}p{0.76\linewidth}@{}}\ssi@meta\end{tabular}\par}
    \vspace{0.6cm}
    {\sffamily\footnotesize\color{ssigrey}
     \begin{tabular}{@{}lll@{}}
       \textbf{Alessandra} -- cryptography &
       \textbf{Benedita} -- architecture, coordination & \textbf{Chloe} -- frontend\\
       \textbf{Dani} -- audit, validation &
       \textbf{Fábio} -- infrastructure, storage, KMS & \textbf{Matilde} -- backend, authentication
     \end{tabular}\par}
    \vfill
    \ifx\ssi@ai\@empty\else
      \noindent\colorbox{ssisoft}{\begin{minipage}{\dimexpr\linewidth-2\fboxsep\relax}\footnotesize
        \vspace{4pt}{\sffamily\bfseries\color{ssiaccent}Generative AI usage declaration}\par\vspace{3pt}
        \ssi@ai\vspace{4pt}\end{minipage}}\par
    \fi
    \vspace{0.4cm}
    {\centering\sffamily\footnotesize\color{ssigrey}
     Universidade da Beira Interior \textperiodcentered{} Faculdade de Engenharia
     \textperiodcentered{} Departamento de Informática\par}
    \restoregeometry
  \end{titlepage}
  \setcounter{page}{2}
  {\hypersetup{linkcolor=black}\tableofcontents}
  \clearpage}

% ---- Running header and footer ----
\pagestyle{fancy}
\fancyhf{}
\fancyhead[L]{\sffamily\footnotesize\color{ssiaccent}\textbf{Perdeu-se na Cloud}}
\fancyhead[R]{\sffamily\footnotesize\color{ssigrey}Deliverable \ssi@number{} \textperiodcentered{} \ssi@title}
\fancyfoot[R]{\sffamily\footnotesize\color{ssiaccent}\thepage}
\fancyfoot[L]{\sffamily\footnotesize\color{ssigrey}Computer Systems Security \textperiodcentered{} UBI 2026/27}
\renewcommand{\headrule}{\color{ssiaccent}\hrule height 0.6pt}
\renewcommand{\footrulewidth}{0pt}
