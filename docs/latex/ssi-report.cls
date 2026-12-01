% Shared class for the five "Perdeu-se na Cloud" deliverables (SSI, UBI, 2026/27).
% Academic-article layout. Generated documents (build/*.tex) only call the macros below;
% edit layout here, content in the Markdown reports.
\NeedsTeXFormat{LaTeX2e}
\ProvidesClass{ssi-report}[2026/11/30 Perdeu-se na Cloud deliverable (article style)]
\LoadClass[11pt,a4paper]{article}

% ---- Fonts: Palatino-style text and maths, Latin Modern typewriter ----
\RequirePackage[T1]{fontenc}
\RequirePackage[utf8]{inputenc}
\RequirePackage{lmodern}
\RequirePackage{tgpagella}
\RequirePackage{mathpazo}
\RequirePackage[english]{babel}
\RequirePackage[a4paper,top=2.8cm,bottom=3cm,left=3cm,right=3cm,headheight=14pt]{geometry}
\RequirePackage[protrusion=true,expansion=true]{microtype}
\RequirePackage{amssymb}
\RequirePackage{graphicx}
\graphicspath{{../figures/}{figures/}}
\RequirePackage{xcolor}
\RequirePackage{booktabs}
\RequirePackage{longtable}
\RequirePackage{array}
\RequirePackage{enumitem}
\RequirePackage{fancyhdr}
\RequirePackage{listings}
\RequirePackage[font=small,labelfont=sc]{caption}
\RequirePackage{hyperref}

% Characters used in the Markdown that pdflatex does not map by itself.
\DeclareUnicodeCharacter{2264}{\ensuremath{\leq}}
\DeclareUnicodeCharacter{2265}{\ensuremath{\geq}}
\DeclareUnicodeCharacter{2192}{\ensuremath{\rightarrow}}
\DeclareUnicodeCharacter{2190}{\ensuremath{\leftarrow}}
\DeclareUnicodeCharacter{2212}{\ensuremath{-}}
\DeclareUnicodeCharacter{2713}{\ensuremath{\checkmark}}

% ---- Restrained palette: black text, one dark blue for links ----
\definecolor{ssilink}{RGB}{0,51,102}
\definecolor{ssigrey}{RGB}{90,90,90}
\hypersetup{colorlinks=true,linkcolor=ssilink,urlcolor=ssilink,citecolor=ssilink,
            pdfauthor={Perdeu-se na Cloud team},pdfcreator={docs/latex/build.py}}

% ---- Paragraphs, lists, tables, code ----
\setlength{\parindent}{1.2em}
\setlength{\parskip}{0.25em}
\setlength{\emergencystretch}{1.5em}
\linespread{1.06}
\setlist{itemsep=0.15em,topsep=0.4em,leftmargin=1.6em}
\setlist[itemize]{label=\textendash}
\renewcommand{\arraystretch}{1.25}
\setlength{\LTpre}{1em}
\setlength{\LTpost}{1em}
\setlength{\heavyrulewidth}{0.8pt}
\setlength{\lightrulewidth}{0.4pt}
\lstset{basicstyle=\ttfamily\footnotesize,breaklines=true,columns=fullflexible,frame=lines,
        framerule=0.4pt,keepspaces=true,aboveskip=1em,belowskip=1em,xleftmargin=1em,xrightmargin=1em}
\newcommand{\tableheader}[1]{\textbf{#1}}
\newcommand{\tablestart}{\toprule}
\newcommand{\tablemid}{\midrule}
\newcommand{\tableend}{\bottomrule}

% ---- Headings: numbered, small capitals, no colour ----
\renewcommand{\section}{\@startsection{section}{1}{\z@}{-3ex \@plus -1ex \@minus -.2ex}{1.4ex \@plus .2ex}%
  {\normalfont\large\scshape}}
\renewcommand{\subsection}{\@startsection{subsection}{2}{\z@}{-2.4ex \@plus -1ex \@minus -.2ex}{0.8ex}%
  {\normalfont\normalsize\bfseries}}
\renewcommand{\subsubsection}{\@startsection{subsubsection}{3}{\z@}{-2ex \@plus -1ex \@minus -.2ex}{0.5ex}%
  {\normalfont\normalsize\itshape}}
\renewcommand{\@seccntformat}[1]{\csname the#1\endcsname.\hspace{0.8em}}

% Block quotes: indented italics (the generator emits \ssiquote{...}).
\newcommand{\ssiquote}[1]{\begin{quote}\itshape #1\end{quote}}

% ---- Metadata set by the generated file ----
\newcommand{\ssi@number}{}
\newcommand{\ssi@title}{}
\newcommand{\ssi@meta}{}
\newcommand{\ssi@ai}{}
\newcommand{\deliverable}[2]{\renewcommand{\ssi@number}{#1}\renewcommand{\ssi@title}{#2}%
  \hypersetup{pdftitle={Deliverable #1 - #2}}}
\newcommand{\metaitem}[2]{\g@addto@macro\ssi@meta{\textsc{\MakeLowercase{#1}} & #2\\}}
\newcommand{\aideclaration}[1]{\renewcommand{\ssi@ai}{#1}}

% Who wrote / reviewed a section (required by the team's role split; see docs/latex/README.md).
\newcommand{\sectionauthors}[2]{%
  {\par\noindent\small\itshape\color{ssigrey}Written by #1; reviewed by #2.\par\medskip}}

% ---- Article-style title block on the first page ----
\newcommand{\makereporttitle}{%
  \thispagestyle{plain}
  \noindent\raisebox{0.3cm}{\includegraphics[height=1.3cm]{logo-ubi}}\hfill\includegraphics[height=1.9cm]{logo-di}\par
  \vspace{0.3cm}\noindent\rule{\linewidth}{0.4pt}\par
  \vspace{1.1cm}
  \begin{center}
    {\small\scshape\lsstyle Computer Systems Security \textperiodcentered{} 2026/27\par}
    \vspace{0.6cm}
    {\LARGE \ssi@title\par}
    \vspace{0.35cm}
    {\large\itshape Perdeu-se na Cloud \textendash{} Deliverable \ssi@number\par}
    \vspace{0.7cm}
    {\normalsize Alessandra \textperiodcentered{} Benedita \textperiodcentered{} Chloe
     \textperiodcentered{} Daniel \textperiodcentered{} Fábio \textperiodcentered{} Matilde\par}
    \vspace{0.15cm}
    {\small\itshape Universidade da Beira Interior, Faculdade de Engenharia, Departamento de Informática\par}
    \vspace{0.6cm}
    {\small\begin{tabular}{@{}r@{\hspace{1em}}p{0.62\linewidth}@{}}\ssi@meta\end{tabular}\par}
  \end{center}
  \ifx\ssi@ai\@empty\else
    \vspace{0.4cm}
    \begin{center}\begin{minipage}{0.86\linewidth}\small
      \noindent\textsc{Generative AI usage declaration.}\enspace\ssi@ai
    \end{minipage}\end{center}
  \fi
  \vspace{0.6cm}
  {\small\hypersetup{linkcolor=black}\setcounter{tocdepth}{1}%
   \renewcommand{\contentsname}{\normalsize\scshape\lsstyle Contents}\tableofcontents}
  \clearpage}

% ---- Running header and footer ----
\pagestyle{fancy}
\fancyhf{}
\fancyhead[L]{\small\scshape Perdeu-se na Cloud}
\fancyhead[R]{\small\itshape Deliverable \ssi@number: \ssi@title}
\fancyfoot[C]{\small\thepage}
\renewcommand{\headrulewidth}{0.4pt}
\renewcommand{\footrulewidth}{0pt}
\fancypagestyle{plain}{\fancyhf{}\fancyfoot[C]{\small\thepage}\renewcommand{\headrulewidth}{0pt}}
