"""The site's theme, `docs/_themes/ntoseye`: its tabs, its sidebar, its edit
links and its light code colours.

`ntoseye_tabs` (conf.py) names the top bar's tabs, each with the page it opens
and the captions of the root page's toctrees whose pages it holds. A page
belongs to the tab of the caption it is listed under, or else of the nearest
page above it that is. The sidebar shows the page's tab: each of its captions
with their pages, and under a page that lists more (the command categories, the
SDK's classes), those, under the headings of the sections that list them, each
heading one the reader can fold. A tab whose title is None holds the captions
the sidebar leaves out; a caption in no tab fails the build, so that a new one
gets its place on purpose.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html import escape
from pathlib import Path
from urllib.parse import urljoin

from pygments.style import Style
from pygments.token import (
    Comment,
    Error,
    Generic,
    Keyword,
    Name,
    Number,
    Operator,
    String,
    Token,
)
from docutils import nodes
from sphinx import addnodes
from sphinx.application import Sphinx
from sphinx.errors import ExtensionError

THEME = Path(__file__).resolve().parents[1] / "_themes" / "ntoseye"

# The page whose section for the release the top bar's version opens.
CHANGELOG = "changelog"


class OneLight(Style):
    """Atom's One Light, the light code colours (theme.toml); the dark ones
    are Pygments' own One Dark."""

    background_color = "#f3f1ea"
    highlight_color = "#e8e4d8"
    styles = {
        Token: "#383a42",
        Comment: "italic #a0a1a7",
        Keyword: "#a626a4",
        Keyword.Constant: "#986801",
        Keyword.Type: "#c18401",
        Name.Builtin: "#c18401",
        Name.Class: "#c18401",
        Name.Constant: "#986801",
        Name.Decorator: "#4078f2",
        Name.Exception: "#c18401",
        Name.Function: "#4078f2",
        Name.Attribute: "#986801",
        Name.Tag: "#e45649",
        Name.Variable: "#e45649",
        String: "#50a14f",
        String.Escape: "#0184bc",
        Number: "#986801",
        Operator: "#0184bc",
        Operator.Word: "#a626a4",
        Generic.Deleted: "#e45649",
        Generic.Emph: "italic",
        Generic.Heading: "bold #4078f2",
        Generic.Inserted: "#50a14f",
        Generic.Output: "#696c77",
        Generic.Prompt: "#a0a1a7",
        Generic.Strong: "bold",
        Generic.Subheading: "bold #4078f2",
        Error: "#e45649",
    }


@dataclass
class Nav:
    # (tab, caption, [(title HTML, docname or URL, is a page)]), in the root
    # page's order.
    groups: list[tuple[int, str, list[tuple[str, str, bool]]]]
    # A page's tab, for the pages the root page lists.
    listed: dict[str, int]
    # The page that lists a page.
    parent: dict[str, str]
    titles: dict[str, str] = field(default_factory=dict)
    # The pages a page lists: (the heading they are under, their docnames).
    children: dict[str, list[tuple[str | None, list[str]]]] = field(default_factory=dict)
    # The changelog's section for this release ("v0.54.0 (2026-12-10)"), if it has one.
    release_anchor: str | None = None


def read_nav(app: Sphinx) -> Nav:
    env = app.env
    root = app.config.root_doc
    tab_of: dict[str, int] = {}
    for number, (title, landing, captions) in enumerate(app.config.ntoseye_tabs):
        if title is not None and landing not in env.all_docs:
            raise ExtensionError(f"ntoseye_tabs: {title!r} opens {landing!r}, which is not a page")
        for caption in captions:
            if caption in tab_of:
                raise ExtensionError(f"ntoseye_tabs: the caption {caption!r} is in two tabs")
            tab_of[caption] = number
    for title, target in app.config.ntoseye_links:
        if "://" not in target and target not in env.all_docs:
            raise ExtensionError(f"ntoseye_links: {title!r} opens {target!r}, which is not a page")

    nav = Nav(groups=[], listed={}, parent={})
    unplaced = set(tab_of)
    for toctree in env.get_doctree(root).findall(addnodes.toctree):
        caption = toctree.get("caption")
        if caption not in tab_of:
            raise ExtensionError(f"the {root} page's toctree {caption!r} is in no tab of ntoseye_tabs")
        unplaced.discard(caption)
        tab = tab_of[caption]
        entries = []
        for title, ref in toctree["entries"]:
            if ref in env.all_docs:
                entries.append((escape(title) if title else page_title(app, nav, ref), ref, True))
                nav.listed.setdefault(ref, tab)
            else:
                entries.append((escape(title or ref), ref, False))
        nav.groups.append((tab, caption, entries))
    if unplaced:
        raise ExtensionError(f"ntoseye_tabs: no toctree has the captions {sorted(unplaced)}")
    for parent, children in env.toctree_includes.items():
        for child in children:
            nav.parent.setdefault(child, parent)
    if CHANGELOG in env.all_docs:
        version = f"v{app.config.release}"
        nav.release_anchor = next(
            (
                section["ids"][0]
                for section in env.get_doctree(CHANGELOG).findall(nodes.section)
                if section[0].astext().split(" ", 1)[0] == version
            ),
            None,
        )
    return nav


def page_title(app: Sphinx, nav: Nav, docname: str) -> str:
    """The page's title as HTML (inline code stays code)."""
    if docname not in nav.titles:
        node = app.env.titles[docname].deepcopy()
        nav.titles[docname] = app.builder.render_partial(node)["title"]
    return nav.titles[docname]


def child_groups(app: Sphinx, nav: Nav, docname: str) -> list[tuple[str | None, list[str]]]:
    """The pages `docname` lists, by the title of the section each toctree is
    in. A page with one toctree gets no heading: its pages are the list."""
    if docname not in nav.children:
        groups = []
        for toctree in app.env.get_doctree(docname).findall(addnodes.toctree):
            docs = [ref for _, ref in toctree["entries"] if ref in app.env.all_docs]
            if not docs:
                continue
            node = toctree.parent
            while node is not None and not isinstance(node, nodes.section):
                node = node.parent
            groups.append((node[0].astext() if node is not None else None, docs))
        if len(groups) == 1:
            groups = [(None, groups[0][1])]
        nav.children[docname] = groups
    return nav.children[docname]


def page_context(app: Sphinx, pagename: str, templatename: str, context: dict, doctree) -> None:
    if app.config.html_theme != "ntoseye":
        return
    nav = getattr(app, "_ntoseye_nav", None)
    if nav is None:
        nav = app._ntoseye_nav = read_nav(app)
    tabs = app.config.ntoseye_tabs
    pathto = context["pathto"]

    # This page, the page that lists it, and so on up to the root.
    chain = [pagename]
    while chain[-1] in nav.parent and len(chain) <= len(nav.parent):
        chain.append(nav.parent[chain[-1]])
    tab = next((nav.listed[doc] for doc in chain if doc in nav.listed), None)
    if tab is None:
        tab = next((n for n, (_, landing, _) in enumerate(tabs) if landing == pagename), None)

    links = [
        {
            "title": title,
            "href": target if "://" in target else pathto(target),
            "active": target == pagename,
        }
        for title, target in app.config.ntoseye_links
    ]
    on_link = any(link["active"] for link in links)
    context["ntoseye_nav"] = [
        {"title": title, "href": pathto(landing), "active": number == tab and not on_link}
        for number, (title, landing, _) in enumerate(tabs)
        if title is not None
    ] + links

    # The sidebar: the page's tab, or the first one for a page in none (the
    # search page) or in a tab the sidebar leaves out (the changelog).
    shown = tab if tab is not None and tabs[tab][0] is not None else 0
    groups = []
    for group_tab, caption, entries in nav.groups:
        if group_tab != shown:
            continue
        items = []
        for title, ref, is_page in entries:
            item = {"title": title, "href": pathto(ref) if is_page else ref, "doc": ref if is_page else None}
            item["groups"] = [
                {
                    "title": heading,
                    "entries": [
                        {"title": page_title(app, nav, doc), "href": pathto(doc), "doc": doc}
                        for doc in docs
                    ],
                }
                for heading, docs in (child_groups(app, nav, ref) if is_page else [])
            ]
            items.append(item)
        groups.append({"caption": caption, "entries": items})
    # The page's own entry stands out, or the nearest one above it.
    sidebar = [
        item
        for group in groups
        for entry in group["entries"]
        for item in [entry, *(child for sub in entry["groups"] for child in sub["entries"])]
    ]
    shown_docs = {item["doc"] for item in sidebar}
    deepest = next((doc for doc in chain if doc in shown_docs), None)
    for item in sidebar:
        item["on"] = item["doc"] is not None and item["doc"] == deepest
        item["current"] = item["doc"] == pagename
    context["ntoseye_groups"] = groups

    # Before a release names its section, the version opens the whole changelog.
    anchor = f"#{nav.release_anchor}" if nav.release_anchor else ""
    context["ntoseye_release"] = pathto(CHANGELOG) + anchor if CHANGELOG in app.env.all_docs else None

    context["ntoseye_edit"] = None
    if pagename in app.env.all_docs and not pagename.startswith(tuple(app.config.ntoseye_generated)):
        source = app.config.ntoseye_edit_sources.get(pagename) or app.env.doc2path(pagename, False).as_posix()
        context["ntoseye_edit"] = urljoin(app.config.ntoseye_edit, source)


def add_script(app: Sphinx) -> None:
    if app.config.html_theme == "ntoseye":
        app.add_js_file("ntoseye.js", loading_method="defer")


def setup(app: Sphinx) -> dict:
    app.add_html_theme("ntoseye", str(THEME))
    # [(title, landing page, [toctree captions])]; title None: not in the sidebar.
    app.add_config_value("ntoseye_tabs", [], "html", types=[list])
    # [(title, page or URL)]: the top bar's links after the tabs.
    app.add_config_value("ntoseye_links", [], "html", types=[list])
    # The URL of the source directory to edit in: a page's "Edit this page"
    # is its source's path from there.
    app.add_config_value("ntoseye_edit", "", "html", types=[str])
    # The pages written at build time, by their docname's start: nothing to edit.
    app.add_config_value("ntoseye_generated", [], "html", types=[list])
    # A page whose text is another file's: {docname: that file's path from
    # the source directory}.
    app.add_config_value("ntoseye_edit_sources", {}, "html", types=[dict])
    app.connect("builder-inited", add_script)
    app.connect("html-page-context", page_context)
    return {"parallel_read_safe": True, "parallel_write_safe": True}
