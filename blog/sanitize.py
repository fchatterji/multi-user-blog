"""Clean the HTML that TinyMCE posts, so stored posts can't carry scripts."""

import nh3

_ATTRIBUTES = {tag: set(attrs) for tag, attrs in nh3.ALLOWED_ATTRIBUTES.items()}
_ATTRIBUTES["*"] = _ATTRIBUTES.get("*", set()) | {"style"}

_STYLE_PROPERTIES = {
    "background-color",
    "color",
    "font-family",
    "font-size",
    "padding-left",
    "text-align",
    "text-decoration",
}


def clean_html(html):
    """Return html with only safe tags, attributes and inline styles left."""
    return nh3.clean(html, attributes=_ATTRIBUTES, filter_style_properties=_STYLE_PROPERTIES)
