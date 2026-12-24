"""The logo as terminal art: a beam enters a glass pyramid and leaves as three rays."""

from rich.console import Console
from rich.text import Text
from rich.theme import Theme

COLOURS = Theme(
    {
        "beam": "white",
        "edge": "#c9a567",
        "ray1": "#b9c6d6",
        "ray2": "#d9a94e",
        "ray3": "#fff6d8",
    }
)
ART = """\
                [edge]╷[/]
               [edge]╱│╲[/]
 [beam]▔─▁[/]          [edge]╱[/] [edge]│[/] [edge]╲[/]           [ray1]▄▄▀▀[/]
    [beam]▔─▁[/]      [edge]╱[/]  [edge]│[/]  [edge]╲[/]      [ray1]▄▄▀▀[/] [ray2]▄▄▀▀[/]
       [beam]▔─▁[/]  [edge]╱[/]   [edge]│[/]   [edge]╲[/] [ray1]▄▄▀▀[/] [ray2]▄▄▀▀[/] [ray3]▄▄▀▀[/]
          [beam]▔●[/][ray1]━━━━━━▄▄▀▀[/] [ray2]▄▄▀▀[/] [ray3]▄▄▀▀[/]
          [edge]╱[/]   [ray2]▔──━━▄▄▀▀[/] [ray3]▄▄▀▀[/]
         [edge]╱[/]      [ray3]▔──━▄▄▀▀[/]
        [edge]╱[/]       [edge]│[/]       [edge]╲[/]     [bold]Obsidray[/]
        [edge]▔▔▔──▁▁▁┴▁▁▁──▔▔▔[/]
"""


def print_banner(console: Console) -> None:
    """Print the logo when a person is watching. Pipes and CI logs stay clean."""
    if console.is_terminal:
        with console.use_theme(COLOURS):
            console.print(Text.from_markup(ART))
